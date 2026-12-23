// internal/collector/pkihttp/pkihttp_test.go
package pkihttp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/adham-baomar/rempart/internal/model"
)

type testCA struct {
	x   *x509.Certificate
	key *ecdsa.PrivateKey
	m   model.Certificate
}

func newCert(t *testing.T, cn string, parent *testCA, tpl *x509.Certificate) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tpl.Subject = pkix.Name{CommonName: cn}
	tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour)
	signer, signerCert := key, tpl
	if parent != nil {
		signer, signerCert = parent.key, parent.x
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{x: x, key: key, m: model.ParseCertificate(der)}
}

func caTemplate() *x509.Certificate {
	return &x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
}

func crlOf(t *testing.T, ca testCA, number int64) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(number), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(48 * time.Hour),
	}, ca.x, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCollect(t *testing.T) {
	var root, sub testCA
	var signer testCA
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	root = newCert(t, "CORP-ROOT", nil, caTemplate())
	subTpl := caTemplate()
	subTpl.CRLDistributionPoints = []string{srv.URL + "/pki/CORP-ROOT.crl", "ldap:///CN=CORP-ROOT,CN=CDP"}
	subTpl.IssuingCertificateURL = []string{srv.URL + "/pki/CORP-ROOT.crt"}
	subTpl.OCSPServer = []string{srv.URL + "/ocsp", srv.URL + "/ocsp-wrong"}
	sub = newCert(t, "CORP SUB", &root, subTpl)
	signerTpl := &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, KeyUsage: x509.KeyUsageDigitalSignature}
	signer = newCert(t, "OCSP-SIGNER", &root, signerTpl)
	wrong := newCert(t, "OCSP-SUB", &sub, &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, KeyUsage: x509.KeyUsageDigitalSignature})

	mux.HandleFunc("/pki/CORP-ROOT.crl", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(crlOf(t, root, 7)) })
	mux.HandleFunc("/pki/CORP-ROOT.crt", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(root.x.Raw) })
	// CRL de l'autorité d'entreprise : %3%8%9 -> « CORP%20SUB(1).crl » ; la delta manque.
	mux.HandleFunc("/CertEnroll/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/CertEnroll/CORP SUB(1).crl" {
			_, _ = w.Write(crlOf(t, sub, 3))
			return
		}
		if strings.HasSuffix(r.URL.Path, ".crt") {
			_, _ = w.Write([]byte("pas un certificat"))
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/ocsp/", func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Path, "/ocsp/"))
		if err != nil {
			t.Errorf("requête OCSP mal encodée : %v", err)
			return
		}
		req, err := ocsp.ParseRequest(raw)
		if err != nil {
			t.Errorf("requête OCSP : %v", err)
			return
		}
		resp, err := ocsp.CreateResponse(root.x, signer.x, ocsp.Response{
			Status: ocsp.Unknown, SerialNumber: req.SerialNumber, ThisUpdate: time.Now(),
			NextUpdate: time.Now().Add(time.Hour), Certificate: signer.x,
		}, signer.key)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(resp)
	})
	mux.HandleFunc("/ocsp-wrong/", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.URL.Path, "/ocsp-wrong/"))
		req, err := ocsp.ParseRequest(raw)
		if err != nil {
			t.Errorf("requête OCSP : %v", err)
			return
		}
		// Signataire émis par l'autorité subordonnée, pas par la racine interrogée.
		resp, err := ocsp.CreateResponse(root.x, wrong.x, ocsp.Response{
			Status: ocsp.Unknown, SerialNumber: req.SerialNumber, ThisUpdate: time.Now(), Certificate: wrong.x,
		}, wrong.key)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(resp)
	})
	mux.HandleFunc("/ocsp-sub/", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(ocsp.UnauthorizedErrorResponse) })

	pki := &model.ADCS{
		Installed: true,
		EnrollmentServices: []model.EnrollmentService{{
			Object: model.Object{DN: "CN=CORP SUB,CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=test"},
			CAName: "CORP SUB", DNSHostName: host, Certificates: []model.Certificate{sub.m},
			Registry: &model.CARegistry{
				CRLDeltaPeriodUnits: 1,
				CRLPublicationURLs: []string{
					"65:C:\\Windows\\system32\\CertSrv\\CertEnroll\\%3%8%9.crl",
					"79:ldap:///CN=%7%8,CN=%2,CN=CDP,CN=Public Key Services,CN=Services,%6%10",
					"6:http://%1/CertEnroll/%3%8%9.crl",
					"0:http://%1/ignored/%3%8%9.crl",
				},
				CACertPublicationURLs: []string{
					"2:http://%1/CertEnroll/%1_%3%4.crt",
					"32:http://" + host + "/ocsp-sub",
				},
			},
		}},
		RootCAs: []model.CAObject{{Certificates: []model.Certificate{root.m}}},
		CRLs:    []model.CRL{{Name: "CORP SUB(1)"}, {Name: "CORP SUB"}},
	}
	eps, crls, warnings, err := Collect(context.Background(), Options{}, pki)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("erreur %v, avertissements %v", err, warnings)
	}
	byURL := map[string]model.PKIEndpoint{}
	for _, e := range eps {
		byURL[e.Kind+" "+strings.TrimPrefix(e.URL, srv.URL)] = e
	}
	if len(eps) != 8 {
		t.Fatalf("%d points : %v", len(eps), byURL)
	}
	check := func(key string, f func(model.PKIEndpoint) bool) {
		t.Helper()
		e, ok := byURL[key]
		if !ok || !f(e) {
			t.Errorf("%s : %+v", key, e)
		}
	}
	check("cdp /pki/CORP-ROOT.crl", func(e model.PKIEndpoint) bool {
		return e.Reachable && e.ContentError == "" && e.CRLNumber == "7" && e.CA == "CORP-ROOT" && e.IssuerCertSHA1 == root.m.SHA1
	})
	check("aia /pki/CORP-ROOT.crt", func(e model.PKIEndpoint) bool { return e.ContentSHA1 == root.m.SHA1 })
	check("ocsp /ocsp", func(e model.PKIEndpoint) bool {
		return e.ResponseVerified && e.OCSPStatus == "successful" && e.SignerSubject == "CN=OCSP-SIGNER" && !e.SignerNotAfter.IsZero()
	})
	check("cdp /CertEnroll/CORP%20SUB(1).crl", func(e model.PKIEndpoint) bool {
		return e.Reachable && e.ContentError == "" && e.CRLNumber == "3" && e.Origin == "registre de CORP SUB" && !e.Delta
	})
	check("cdp /CertEnroll/CORP%20SUB(1)+.crl", func(e model.PKIEndpoint) bool { return e.Delta && e.Status == 404 && e.Reachable })
	check("aia /CertEnroll/"+host+"_CORP%20SUB(1).crt", func(e model.PKIEndpoint) bool {
		return strings.HasPrefix(e.ContentError, "certificat illisible")
	})
	check("ocsp /ocsp-wrong", func(e model.PKIEndpoint) bool {
		return !e.ResponseVerified && e.SignerSubject == "CN=OCSP-SUB" &&
			strings.HasPrefix(e.ContentError, "réponse signée par CN=OCSP-SUB, certificat émis par CN=CORP SUB et non par l'autorité CN=CORP-ROOT")
	})
	check("ocsp /ocsp-sub", func(e model.PKIEndpoint) bool { return e.OCSPStatus == "unauthorized" && !e.ResponseVerified })

	if len(crls) != 2 || crls[0].URL == "" || crls[0].IssuerCertSHA1 == "" {
		t.Errorf("CRL HTTP : %+v", crls)
	}
}

func TestUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	root := newCert(t, "R", nil, caTemplate())
	tpl := caTemplate()
	tpl.CRLDistributionPoints = []string{u + "/r.crl"}
	sub := newCert(t, "S", &root, tpl)
	eps, _, _, err := Collect(context.Background(), Options{}, &model.ADCS{
		RootCAs: []model.CAObject{{Certificates: []model.Certificate{root.m, sub.m}}},
	})
	if err != nil || len(eps) != 1 || eps[0].Reachable || eps[0].Error == "" || strings.Contains(eps[0].Error, u+"/r.crl\"") {
		t.Fatalf("%v %+v", err, eps)
	}
}

func TestExpand(t *testing.T) {
	v := vars{serverDNS: "ca01.corp.test", caName: "CORP CA", configDN: "CN=Configuration,DC=corp,DC=test", suffix: "(2)"}
	got := v.expand("http://%2/x/%1_%3%4.crt|%3%8%9.crl|%7|%6%10|%11", true)
	want := "http://ca01/x/ca01.corp.test_CORP%20CA(2).crt|CORP%20CA(2)+.crl|CORP%20CA|CN=Configuration,DC=corp,DC=test?certificateRevocationList?base?objectClass=cRLDistributionPoint|?cACertificate?base?objectClass=certificationAuthority"
	if got != want {
		t.Errorf("expand :\n%s\n%s", got, want)
	}
	if s := keySuffix("CORP", []model.CRL{{Name: "CORP(3)"}, {Name: "CORP(10)"}, {Name: "CORPX(20)"}, {Name: "CORP(4)", URL: "http://x"}}); s != "(10)" {
		t.Errorf("suffixe %q", s)
	}
	// La requête OCSP est décodable.
	ca := newCert(t, "X", nil, caTemplate())
	req, err := ocspRequest(ca.x)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := ocsp.ParseRequest(req); err != nil || r.HashAlgorithm != crypto.SHA1 {
		t.Errorf("requête OCSP : %v %+v", err, r)
	}
	_ = url.PathEscape
}
