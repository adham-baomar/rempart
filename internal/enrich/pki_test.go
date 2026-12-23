// internal/enrich/pki_test.go
package enrich

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichCRLs(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	at := func(h float64) time.Time { return now.Add(time.Duration(h * float64(time.Hour))) }
	ptr := func(t time.Time) *time.Time { return &t }
	far := now.AddDate(5, 0, 0)
	pki := &model.ADCS{CRLs: []model.CRL{
		{Name: "valid", Kind: "base", NextUpdate: at(100), NextPublish: ptr(at(50)), IssuerCertSHA1: "A", IssuerNotAfter: far},
		{Name: "overdue", Kind: "base", NextUpdate: at(20), NextPublish: ptr(at(-3)), IssuerCertSHA1: "A", IssuerNotAfter: far},
		{Name: "grace", Kind: "base", NextUpdate: at(20), NextPublish: ptr(at(-1)), IssuerCertSHA1: "A", IssuerNotAfter: far},
		{Name: "expired", Kind: "base", NextUpdate: at(-5.5), IssuerCertSHA1: "A", IssuerNotAfter: far},
		{Name: "oldkey", Kind: "base", NextUpdate: at(-900), IssuerCertSHA1: "B", IssuerNotAfter: at(-1000)},
		{Name: "unverified", Kind: "base", NextUpdate: at(10)},
		{Name: "broken", Kind: "delta", ParseError: "asn1"},
	}}
	got := map[string]CRL{}
	for _, c := range enrichCRLs(pki, now) {
		got[c.Name] = c
	}
	check := func(name string, ok bool, what string) {
		t.Helper()
		if !ok {
			t.Errorf("%s : %s (%+v)", name, what, got[name])
		}
	}
	v := got["valid"]
	check("valid", v.Parsed && v.IssuerActive && !v.Expired && !v.PublishOverdue && v.HoursRemaining == 100 && v.HasNextPublish, "état")
	check("valid", v.NextUpdate == "2026-12-22 16:00 UTC" && v.Location == "ldap:///" && v.Source == "ldap", "dates et source")
	check("overdue", got["overdue"].PublishOverdue, "publication en retard attendue")
	check("grace", !got["grace"].PublishOverdue, "retard d'une heure toléré")
	e := got["expired"]
	check("expired", e.Expired && e.HoursRemaining == -6, "expirée, -6 h")
	check("oldkey", got["oldkey"].SignatureVerified && !got["oldkey"].IssuerActive, "émetteur expiré : inactif")
	check("unverified", !got["unverified"].SignatureVerified && !got["unverified"].IssuerActive, "non vérifiée")
	check("broken", !got["broken"].Parsed && got["broken"].Issuer == "broken", "illisible")
}

func TestEnrichNTAuth(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	cert := func(sha1, subject string, notAfter time.Time) model.Certificate {
		return model.Certificate{SHA1: sha1, Subject: subject, NotAfter: notAfter}
	}
	valid, past := now.AddDate(3, 0, 0), now.AddDate(-1, 0, 0)
	pki := &model.ADCS{
		EnrollmentServices: []model.EnrollmentService{{CAName: "SubCA01", Certificates: []model.Certificate{cert("CUR", "CN=SubCA01", valid)}}},
		RootCAs:            []model.CAObject{{Certificates: []model.Certificate{cert("ROOT", "CN=Root", valid)}}},
		AIACAs: []model.CAObject{{Certificates: []model.Certificate{
			cert("OLD", "CN=SubCA01", past), cert("CUR", "CN=SubCA01", valid),
		}}},
		NTAuth: &model.CAObject{Certificates: []model.Certificate{
			cert("CUR", "CN=SubCA01", valid), cert("OLD", "CN=SubCA01", past),
			cert("ROOT", "CN=Root", valid), cert("EVIL", "CN=SubCA01", valid),
		}},
	}
	got := enrichNTAuth(pki, now)
	var summary []string
	for _, n := range got {
		summary = append(summary, n.SHA1+":"+n.EnterpriseCA+":"+map[bool]string{true: "expiré", false: "valide"}[n.Expired])
	}
	// EVIL a le sujet de SubCA01 mais n'est pas publié sous CN=AIA : inconnu.
	want := []string{"CUR:SubCA01:valide", "OLD:SubCA01:expiré", "ROOT::valide", "EVIL::valide"}
	if !slices.Equal(summary, want) {
		t.Errorf("NTAuth %v, attendu %v", summary, want)
	}
	if got[2].Origin != "autorité racine ou AIA de l'annuaire, sans service d'inscription" || got[3].Origin != "même nom que l'autorité d'entreprise SubCA01, mais autre certificat (ni actuel ni publié sous CN=AIA : ancienne installation ?)" {
		t.Errorf("origines %q / %q", got[2].Origin, got[3].Origin)
	}
	// Même nom commun, DN complet différent (réinstallation avec un autre sujet).
	pki.NTAuth.Certificates = []model.Certificate{cert("Y", "CN=SubCA01,OU=IT,O=Corp,C=FR", valid)}
	if o := enrichNTAuth(pki, now)[0].Origin; !strings.HasPrefix(o, "même nom que l'autorité d'entreprise SubCA01") {
		t.Errorf("origine %q", o)
	}
	pki.NTAuth.Certificates = []model.Certificate{cert("X", "CN=Other", valid)}
	if o := enrichNTAuth(pki, now)[0].Origin; o != "autorité inconnue de l'annuaire" {
		t.Errorf("origine %q", o)
	}
	if len(enrichNTAuth(&model.ADCS{}, now)) != 0 {
		t.Error("NTAuth absent : liste vide attendue")
	}
}

func TestCAAudit(t *testing.T) {
	if m := caAudit(127); len(m) != 0 {
		t.Errorf("127 : %v", m)
	}
	if m := caAudit(127 &^ 8); !slices.Equal(m, []string{"révocation et publication des CRL"}) {
		t.Errorf("sans 8 : %v", m)
	}
	if m := caAudit(0); len(m) != 7 {
		t.Errorf("0 : %v", m)
	}
}

func TestEnrichPKIEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	pki := &model.ADCS{
		EnrollmentServices: []model.EnrollmentService{{Certificates: []model.Certificate{{SHA1: "SUB"}}}},
		RootCAs:            []model.CAObject{{Certificates: []model.Certificate{{SHA1: "ROOT"}}}},
		CRLs: []model.CRL{
			{Name: "SUB", Kind: "base", Number: "1F", IssuerCertSHA1: "SUB"},
			{Name: "SUB", Kind: "base", Number: "1A", IssuerCertSHA1: "SUB", URL: "http://pki/sub.crl"},
			{Name: "ROOT", Kind: "base", Number: "5", IssuerCertSHA1: "ROOT", URL: "http://pki/root.crl"},
		},
		PKIEndpoints: []model.PKIEndpoint{
			{Kind: "cdp", URL: "http://pki/sub.crl", Reachable: true, Status: 200},
			{Kind: "cdp", URL: "http://pki/root.crl", Reachable: true, Status: 200},
			{Kind: "cdp", URL: "http://down/x.crl", Error: "dial tcp: i/o timeout"},
			{Kind: "aia", URL: "http://pki/sub.crt", Reachable: true, Status: 200, IssuerCertSHA1: "SUB", ContentSHA1: "ROOT"},
			{Kind: "aia", URL: "http://pki/root.crt", Reachable: true, Status: 200, ContentSHA1: "ROOT"},
			{Kind: "aia", URL: "http://pki/404.crt", Reachable: true, Status: 404, Error: "réponse HTTP 404"},
			{Kind: "ocsp", URL: "http://pki/ocsp", Reachable: true, Status: 200, ResponseVerified: true,
				SignerSubject: "CN=OCSP", SignerNotAfter: now.Add(36 * time.Hour)},
		},
	}
	crls := enrichCRLs(pki, now)
	if !crls[1].OlderThanLDAP || crls[1].LDAPNumber != "1F" || crls[1].Source != "http" || crls[1].Location != "http://pki/sub.crl" || crls[2].OlderThanLDAP {
		t.Fatalf("CRL HTTP : %+v / %+v", crls[1], crls[2])
	}
	got := enrichPKIEndpoints(pki, crls, now)
	var summary []string
	for _, e := range got {
		summary = append(summary, map[bool]string{true: "ok", false: "ko"}[e.ContentOK]+" "+e.Problem)
	}
	want := []string{
		"ok CRL n° 1A, plus ancienne que celle de l'annuaire (n° 1F)",
		"ok ",
		"ko injoignable : dial tcp: i/o timeout",
		"ko sert le certificat ROOT, pas celui de l'autorité",
		"ok ",
		"ko réponse HTTP 404",
		"ok ",
	}
	if !slices.Equal(summary, want) {
		t.Errorf("points :\n%q\n%q", summary, want)
	}
	if !got[0].OlderThanLDAP || got[6].SignerDaysRemaining != 1 || got[6].SignerNotAfter != "2026-12-19 12:00 UTC" {
		t.Errorf("CDP/OCSP : %+v / %+v", got[0], got[6])
	}
}
