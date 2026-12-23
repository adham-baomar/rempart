// internal/enrich/adcsweb_test.go
//
// Collection web_enrollment : relayable en HTTP (401 + NTLM/Negotiate), en
// HTTPS seulement si l'EPA n'est pas exigée ; source http_ca obligatoire.
package enrich

import (
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichWebEnrollment(t *testing.T) {
	ep := func(url string, https bool, status int, epa string, schemes ...string) model.WebEnrollmentEndpoint {
		return model.WebEnrollmentEndpoint{URL: url, Kind: model.WebEnrollmentCertsrv, CAName: "CORP-CA",
			HTTPS: https, Reachable: status != 0, Status: status, AuthSchemes: schemes, EPA: epa}
	}
	adcs := &model.ADCS{WebEnrollment: []model.WebEnrollmentEndpoint{
		ep("http://a/certsrv/", false, 401, model.EPANA, "Negotiate", "NTLM"),
		ep("http://b/certsrv/", false, 401, model.EPANA, "negotiate"),
		ep("http://c/certsrv/", false, 401, model.EPANA, "Basic"),
		ep("http://d/certsrv/", false, 0, model.EPANA),
		ep("https://e/certsrv/", true, 401, model.EPANotRequired, "Negotiate"),
		ep("https://f/certsrv/", true, 401, model.EPARequired, "Negotiate"),
		ep("https://g/certsrv/", true, 401, model.EPAUnknown, "NTLM"),
		{URL: "https://h/CORP-CA_CES_Kerberos/service.svc/CES", Kind: model.WebEnrollmentCES, HTTPS: true, Reachable: true, Status: 401, AuthSchemes: []string{"Negotiate"}, EPA: model.EPANotRequired},
	}}
	got := enrichWebEnrollment(adcs)
	want := map[string][2]bool{ // relayableHttp, relayableHttps
		"http://a/certsrv/": {true, false}, "http://b/certsrv/": {true, false},
		"http://c/certsrv/": {false, false}, "http://d/certsrv/": {false, false},
		"https://e/certsrv/": {false, true}, "https://f/certsrv/": {false, false},
		"https://g/certsrv/": {false, false}, "https://h/CORP-CA_CES_Kerberos/service.svc/CES": {false, true},
	}
	if len(got) != len(want) {
		t.Fatalf("%d points, %d attendus", len(got), len(want))
	}
	for _, w := range got {
		if r := want[w.URL]; w.RelayableHTTP != r[0] || w.RelayableHTTPS != r[1] {
			t.Errorf("%s : http %v https %v, attendu %v", w.URL, w.RelayableHTTP, w.RelayableHTTPS, r)
		}
		if w.AuthSchemes == nil {
			t.Errorf("%s : authSchemes nil", w.URL)
		}
	}
	if got[7].KindLabel != "service d'inscription (CES)" || got[0].KindLabel != "inscription web" {
		t.Errorf("libellés : %q / %q", got[0].KindLabel, got[7].KindLabel)
	}
	if n := enrichWebEnrollment(nil); n == nil || len(n) != 0 {
		t.Errorf("sans AD CS : %v", n)
	}

	snap := &model.Snapshot{Meta: model.Meta{Sources: []string{model.SourceLDAP, model.SourceLDAPADCS}}}
	if webEnrollmentUnavailable(snap) == "" {
		t.Error("sans http_ca : collection évaluée")
	}
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceHTTPCA)
	if why := webEnrollmentUnavailable(snap); why != "" {
		t.Errorf("avec http_ca : %s", why)
	}
}
