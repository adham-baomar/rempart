// internal/enrich/pki_test.go
package enrich

import (
	"slices"
	"testing"
	"time"

	"github.com/adham75/rempart/internal/model"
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
	if got[2].Origin != "autorité racine ou AIA de l'annuaire, sans service d'inscription" || got[3].Origin != "autorité inconnue de l'annuaire" {
		t.Errorf("origines %q / %q", got[2].Origin, got[3].Origin)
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
