// internal/collector/adcsweb/adcsweb_test.go
package adcsweb

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

// fakeAuth produit un jeton qui dit s'il porte une liaison de canal.
type fakeAuth struct{ calls atomic.Int32 }

func (f *fakeAuth) Token(spn string, cb []byte) ([]byte, error) {
	f.calls.Add(1)
	if cb != nil {
		return []byte("TOKEN-CB:" + spn), nil
	}
	return []byte("TOKEN-NOCB:" + spn), nil
}

// iisLike simule IIS : 401 sans en-tête Authorization, puis 200 selon la
// politique EPA (require : la liaison de canal est exigée).
func iisLike(require bool, seen *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if h == "" {
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", "NTLM")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		seen.Add(1)
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Negotiate "))
		if err != nil || !bytes.Contains(raw, []byte("TOKEN-")) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if require && !bytes.Contains(raw, []byte("TOKEN-CB:")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}

func endpoint(t *testing.T, srv *httptest.Server) model.WebEnrollmentEndpoint {
	u, err := url.Parse(srv.URL + "/certsrv/")
	if err != nil {
		t.Fatal(err)
	}
	return model.WebEnrollmentEndpoint{URL: u.String(), Kind: model.WebEnrollmentCertsrv, Host: u.Hostname(), HTTPS: u.Scheme == "https"}
}

func TestProbeHTTP(t *testing.T) {
	var seen atomic.Int32
	srv := httptest.NewServer(iisLike(false, &seen))
	defer srv.Close()
	auth := &fakeAuth{}
	e := endpoint(t, srv)
	probe(context.Background(), Options{Auth: auth}, &e)
	if !e.Reachable || e.Status != 401 || e.EPA != model.EPANA || !OffersNTLM(e.AuthSchemes) || len(e.AuthSchemes) != 2 {
		t.Errorf("%+v", e)
	}
	if auth.calls.Load() != 0 || seen.Load() != 0 {
		t.Error("aucun jeton ne doit être envoyé en HTTP")
	}
}

func TestProbeHTTPSEPA(t *testing.T) {
	for _, tc := range []struct {
		name    string
		require bool
		want    string
	}{{"sans EPA", false, model.EPANotRequired}, {"EPA exigée", true, model.EPARequired}} {
		t.Run(tc.name, func(t *testing.T) {
			var seen atomic.Int32
			srv := httptest.NewTLSServer(iisLike(tc.require, &seen))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			auth := &fakeAuth{}
			e := endpoint(t, srv)
			probe(context.Background(), Options{Auth: auth, Roots: roots}, &e)
			if !e.TLSVerified || e.EPA != tc.want || seen.Load() != 2 || auth.calls.Load() != 2 {
				t.Errorf("%+v (requêtes authentifiées : %d)", e, seen.Load())
			}
		})
	}
}

func TestProbeHTTPSNoTokenWithoutTrust(t *testing.T) {
	var seen atomic.Int32
	srv := httptest.NewTLSServer(iisLike(false, &seen))
	defer srv.Close()
	auth := &fakeAuth{}
	e := endpoint(t, srv)
	probe(context.Background(), Options{Auth: auth, Roots: x509.NewCertPool()}, &e)
	if e.TLSVerified || e.TLSError == "" || e.EPA != model.EPAUnknown || !strings.Contains(e.EPADetail, "certificat") {
		t.Errorf("%+v", e)
	}
	if auth.calls.Load() != 0 || seen.Load() != 0 {
		t.Error("jeton envoyé à un serveur non vérifié")
	}
	// Sans authentificateur : EPA inconnue, raison donnée.
	e = endpoint(t, srv)
	probe(context.Background(), Options{}, &e)
	if e.EPA != model.EPAUnknown || !strings.Contains(e.EPADetail, "--auth sspi") {
		t.Errorf("%+v", e)
	}
}

func TestProbeUnreachableAndRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://ca.corp.test/certsrv/", http.StatusFound)
	}))
	e := endpoint(t, srv)
	probe(context.Background(), Options{}, &e)
	if e.Status != http.StatusFound || e.Location != "https://ca.corp.test/certsrv/" || OffersNTLM(e.AuthSchemes) {
		t.Errorf("redirection : %+v", e)
	}
	srv.Close()
	e = endpoint(t, srv)
	probe(context.Background(), Options{}, &e)
	if e.Reachable || e.Error == "" {
		t.Errorf("injoignable : %+v", e)
	}
}

func TestEndpoints(t *testing.T) {
	es := []model.EnrollmentService{
		{CAName: "CA1", DNSHostName: "ca1.corp.test", EnrollmentServers: []string{
			"1\n2\n0\nhttps://ces.corp.test/CA1_CES_Kerberos/service.svc/CES\n",
			"2\n4\n0\nhttps://ces.corp.test/CA1_CES_UsernamePassword/service.svc/CES",
			"bad",
			"1\n2\n0\nftp://x/",
		}},
		{CAName: "CA2", DNSHostName: "ca1.corp.test"}, // même hôte : pas de doublon
		{CAName: "CA3"}, // sans nom DNS
	}
	eps := Endpoints(es)
	var urls []string
	for _, e := range eps {
		urls = append(urls, e.URL+" "+e.Kind+" "+e.CESAuth)
	}
	want := []string{
		"http://ca1.corp.test/certsrv/ certsrv ",
		"https://ca1.corp.test/certsrv/ certsrv ",
		"https://ces.corp.test/CA1_CES_Kerberos/service.svc/CES ces Kerberos",
		"https://ces.corp.test/CA1_CES_UsernamePassword/service.svc/CES ces nom d'utilisateur et mot de passe",
	}
	if strings.Join(urls, "|") != strings.Join(want, "|") {
		t.Errorf("points :\n%s", strings.Join(urls, "\n"))
	}
}

func TestSPNEGOInit(t *testing.T) {
	tok := SPNEGOInit(bytes.Repeat([]byte{0xAB}, 300))
	var outer asn1.RawValue
	if rest, err := asn1.Unmarshal(tok, &outer); err != nil || len(rest) != 0 || outer.Class != asn1.ClassApplication || outer.Tag != 0 {
		t.Fatalf("enveloppe : %v %+v", err, outer)
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(outer.Bytes, &oid)
	if err != nil || !oid.Equal(oidSPNEGO) {
		t.Fatalf("OID : %v %v", err, oid)
	}
	var inner asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &inner); err != nil || inner.Class != asn1.ClassContextSpecific || inner.Tag != 0 {
		t.Fatalf("negTokenInit : %v %+v", err, inner)
	}
	if !bytes.Contains(inner.Bytes, bytes.Repeat([]byte{0xAB}, 300)) {
		t.Error("jeton absent")
	}
}

func TestChannelBindingsAndHash(t *testing.T) {
	cb := ChannelBindings([]byte("tls-server-end-point:abc"))
	if len(cb) != 32+24 || cb[24] != 24 || cb[28] != 32 || string(cb[32:]) != "tls-server-end-point:abc" {
		t.Errorf("%x", cb)
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	if h := CertificateHash(srv.Certificate()); len(h) != 32 {
		t.Errorf("hachage : %d octets", len(h))
	}
}

func TestCollectCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Collect(ctx, Options{}, []model.EnrollmentService{{CAName: "CA", DNSHostName: "ca.corp.test"}}); err == nil {
		t.Error("annulation : erreur attendue")
	}
	eps, _, err := Collect(context.Background(), Options{}, nil)
	if err != nil || eps == nil || len(eps) != 0 {
		t.Errorf("aucune autorité : %v %v", eps, err)
	}
}
