// internal/collector/ldap/adcs_test.go
//
// Collecte AD CS sur une fausse PKI : un modèle ESC1 typique, un modèle
// d'agent d'inscription, une autorité d'entreprise, la racine, NTAuth, une
// stratégie d'émission liée à un groupe, et un conteneur AIA absent.
package ldap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

const testPKS = "CN=Public Key Services,CN=Services," + testConfigDN

func testCACert(t *testing.T) []byte {
	t.Helper()
	der, _ := testCAKey(t)
	return der
}

// testCAKey crée le certificat autosigné CORP-CA et renvoie aussi sa clé.
func testCAKey(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x1A2B),
		Subject:               pkix.Name{CommonName: "CORP-CA"},
		NotBefore:             time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

// period encode une durée au format pKIExpirationPeriod.
func period(d time.Duration) string {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(-int64(d/100)))
	return string(b)
}

func fakePKI(t *testing.T, caDER []byte) *fakeServer {
	t.Helper()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		sd := map[string][]string{}
		if goldap.FindControl(req.controls, goldap.ControlTypeMicrosoftSDFlags) != nil {
			sd["nTSecurityDescriptor"] = []string{"\x01\x00\x04\x8c"}
		}
		with := func(m map[string][]string) map[string][]string {
			for k, v := range sd {
				m[k] = v
			}
			return m
		}
		switch {
		case req.base == testPKS && strings.Contains(req.filter, "container"):
			return []fakeEntry{
				{dn: testPKS, attrs: with(map[string][]string{"name": {"Public Key Services"}})},
				{dn: "CN=Certificate Templates," + testPKS, attrs: with(map[string][]string{"name": {"Certificate Templates"}})},
			}, nil
		case req.base == "CN=Certificate Templates,"+testPKS:
			return []fakeEntry{
				{dn: "CN=VPNUser,CN=Certificate Templates," + testPKS, attrs: with(map[string][]string{
					"name": {"VPNUser"}, "displayName": {"VPN Utilisateur"},
					"msPKI-Cert-Template-OID":              {"1.3.6.1.4.1.311.21.8.1.2.3"},
					"msPKI-Template-Schema-Version":        {"2"},
					"revision":                             {"100"},
					"msPKI-Certificate-Name-Flag":          {"1"},
					"msPKI-Enrollment-Flag":                {"-2147483648"}, // bit 31 : valeur signée dans AD
					"msPKI-RA-Signature":                   {"0"},
					"pKIExtendedKeyUsage":                  {"1.3.6.1.5.5.7.3.2"},
					"msPKI-Certificate-Application-Policy": {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.1"},
					"msPKI-Minimal-Key-Size":               {"2048"},
					"pKIExpirationPeriod":                  {period(365 * 24 * time.Hour)},
					"pKIOverlapPeriod":                     {period(42 * 24 * time.Hour)},
				})},
				{dn: "CN=EnrollmentAgent,CN=Certificate Templates," + testPKS, attrs: with(map[string][]string{
					"name": {"EnrollmentAgent"}, "msPKI-Template-Schema-Version": {"1"},
					"pKIExtendedKeyUsage": {"1.3.6.1.4.1.311.20.2.1"},
					"pKIExpirationPeriod": {"\x01\x02"}, // tronqué
				})},
			}, nil
		case req.base == "CN=Enrollment Services,"+testPKS:
			return []fakeEntry{{dn: "CN=CORP-CA,CN=Enrollment Services," + testPKS, attrs: with(map[string][]string{
				"cn": {"CORP-CA"}, "name": {"CORP-CA"}, "dNSHostName": {"ca01.corp.test"}, "flags": {"10"},
				"cACertificateDN":      {"CN=CORP-CA"},
				"certificateTemplates": {"VPNUser", "User", "Machine"},
				"cACertificate":        {string(caDER)},
			})}}, nil
		case req.base == "CN=Certification Authorities,"+testPKS:
			return []fakeEntry{{dn: "CN=CORP-CA,CN=Certification Authorities," + testPKS, attrs: with(map[string][]string{
				"name": {"CORP-CA"}, "cACertificate": {string(caDER)},
			})}}, nil
		case req.base == "CN=NTAuthCertificates,"+testPKS:
			return []fakeEntry{{dn: req.base, attrs: with(map[string][]string{
				"name": {"NTAuthCertificates"}, "cACertificate": {string(caDER), "pas un certificat"},
			})}}, nil
		case req.base == "CN=OID,"+testPKS:
			return []fakeEntry{{dn: "CN=123.ABC,CN=OID," + testPKS, attrs: with(map[string][]string{
				"name": {"123.ABC"}, "displayName": {"Haute assurance"},
				"msPKI-Cert-Template-OID": {"1.3.6.1.4.1.311.21.8.1.2.400"}, "flags": {"2"},
				"msDS-OIDToGroupLink": {"CN=PKI Admins,OU=Groups,DC=corp,DC=test"},
			})}}, nil
		}
		// CN=AIA est déclaré absent par srv.noSuchObject dans le test.
		return nil, nil
	}
	return srv
}

func TestCollectADCS(t *testing.T) {
	caDER := testCACert(t)
	srv := fakePKI(t, caDER)
	srv.noSuchObject = func(base string) bool { return strings.HasPrefix(base, "CN=AIA,") }
	conn := dialFake(t, srv)

	pki, warnings, err := conn.CollectADCS(context.Background(), testRootDSE(), CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if !pki.Installed || len(pki.Containers) != 2 || pki.Containers[0].SecurityDescriptor == nil {
		t.Fatalf("conteneurs : %+v", pki.Containers)
	}
	if len(pki.Templates) != 2 || len(pki.EnrollmentServices) != 1 || len(pki.RootCAs) != 1 ||
		len(pki.AIACAs) != 0 || pki.NTAuth == nil || len(pki.IssuancePolicies) != 1 {
		t.Fatalf("PKI : %+v", pki)
	}
	// Deux anomalies : la période tronquée et le certificat NTAuth illisible.
	if len(warnings) != 2 {
		t.Errorf("avertissements : %v", warnings)
	}

	vpn := pki.Templates[0]
	if !vpn.EnrolleeSuppliesSubject() || vpn.RequiresManagerApproval() || !vpn.AllowsAuthentication() ||
		vpn.SchemaVersion != 2 || vpn.Validity != 365*24*time.Hour || vpn.RenewalPeriod != 42*24*time.Hour ||
		vpn.EnrollmentFlag != 0x80000000 || vpn.MinimalKeySize != 2048 || vpn.SecurityDescriptor == nil {
		t.Errorf("modèle VPNUser : %+v", vpn)
	}
	if got := vpn.EffectiveEKUs(); len(got) != 2 || got[1] != model.EKUServerAuth {
		t.Errorf("EKU effectifs v2 : %v", got)
	}
	agent := pki.Templates[1]
	if !agent.IsEnrollmentAgent() || agent.AllowsAuthentication() || agent.Validity != 0 {
		t.Errorf("modèle EnrollmentAgent : %+v", agent)
	}

	ca := pki.EnrollmentServices[0]
	if !ca.Publishes("vpnuser") || ca.Publishes("WebServer") || ca.DNSHostName != "ca01.corp.test" || len(ca.Certificates) != 1 {
		t.Errorf("autorité : %+v", ca)
	}
	cert := ca.Certificates[0]
	if cert.Subject != "CN=CORP-CA" || !cert.IsCA || !cert.SelfSigned || cert.SerialNumber != "1A2B" ||
		cert.PublicKeyBits != 256 || len(cert.SHA1) != 40 || cert.ParseError != "" ||
		cert.Expired(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) || !cert.Expired(time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("certificat : %+v", cert)
	}
	if n := pki.NTAuth.Certificates; len(n) != 2 || n[1].ParseError == "" || n[1].SHA256 == "" {
		t.Errorf("NTAuth : %+v", n)
	}
	if p := pki.IssuancePolicies[0]; p.GroupLink == "" || p.OID == "" {
		t.Errorf("stratégie d'émission : %+v", p)
	}
}

// Les CRL de CN=CDP sont décodées et vérifiées avec les certificats d'autorité
// lus juste avant ; le marqueur d'un octet de deltaRevocationList est ignoré.
func TestCollectADCSCRLs(t *testing.T) {
	caDER, key := testCAKey(t)
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(3), ThisUpdate: now, NextUpdate: now.Add(7 * 24 * time.Hour),
	}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := fakePKI(t, caDER)
	srv.noSuchObject = func(base string) bool { return strings.HasPrefix(base, "CN=AIA,") }
	cdp := "CN=CDP," + testPKS
	prev := srv.handler
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		if req.base != cdp {
			return prev(req)
		}
		if goldap.FindControl(req.controls, goldap.ControlTypeMicrosoftSDFlags) != nil {
			t.Error("descripteurs de sécurité demandés pour CN=CDP")
		}
		return []fakeEntry{
			{dn: "CN=CORP-CA,CN=ca01,CN=CDP," + testPKS, attrs: map[string][]string{
				"cn": {"CORP-CA"}, "certificateRevocationList": {string(crlDER)}, "deltaRevocationList": {"\x00"},
			}},
			{dn: "CN=OLD-CA,CN=ca02,CN=CDP," + testPKS, attrs: map[string][]string{
				"cn": {"OLD-CA"}, "certificateRevocationList": {"0123456789abcdef-pas une CRL"},
			}},
		}, nil
	}
	conn := dialFake(t, srv)
	pki, warnings, err := conn.CollectADCS(context.Background(), testRootDSE(), CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if !pki.CDPRead || len(pki.CRLs) != 2 {
		t.Fatalf("CRL : lues %v, %+v", pki.CDPRead, pki.CRLs)
	}
	c := pki.CRLs[0]
	if c.Name != "CORP-CA" || c.Host != "ca01" || c.Kind != model.CRLKindBase || c.Number != "3" ||
		c.IssuerCertSHA1 != pki.EnrollmentServices[0].Certificates[0].SHA1 || !c.NextUpdate.Equal(now.Add(7*24*time.Hour)) {
		t.Errorf("CRL de CORP-CA : %+v", c)
	}
	if bad := pki.CRLs[1]; bad.ParseError == "" || bad.Host != "ca02" {
		t.Errorf("CRL illisible : %+v", bad)
	}
	// Deux anomalies de fakePKI + la CRL illisible.
	if len(warnings) != 3 {
		t.Errorf("avertissements : %v", warnings)
	}
}

func TestCollectADCSCRLFailure(t *testing.T) {
	srv := fakePKI(t, testCACert(t))
	srv.noSuchObject = func(base string) bool { return strings.HasPrefix(base, "CN=AIA,") }
	srv.fail = func(base string) bool { return strings.HasPrefix(base, "CN=CDP,") }
	conn := dialFake(t, srv)
	pki, warnings, err := conn.CollectADCS(context.Background(), testRootDSE(), CollectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if pki.CDPRead || pki.CRLs != nil || !strings.Contains(strings.Join(warnings, "|"), "CRL de l'annuaire (CN=CDP) non lues") {
		t.Errorf("échec de CN=CDP : lu %v, avertissements %v", pki.CDPRead, warnings)
	}
}

func TestCollectADCSNotInstalled(t *testing.T) {
	srv := newFakeServer(t, listenLocal(t))
	srv.noSuchObject = func(string) bool { return true }
	conn := dialFake(t, srv)
	pki, warnings, err := conn.CollectADCS(context.Background(), testRootDSE(), CollectOptions{})
	if err != nil || pki.Installed || len(warnings) != 0 {
		t.Fatalf("forêt sans AD CS : %+v, %v, %v", pki, warnings, err)
	}
}
