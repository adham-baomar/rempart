// internal/enrich/adcsweb.go
//
// Points d'inscription web AD CS (collection web_enrollment, ESC8).
//
// Un point est relayable quand il demande une authentification Windows qui
// accepte NTLM (schéma NTLM, ou Negotiate qui se replie sur NTLM) :
//
//   - en HTTP : toujours (aucune liaison de canal possible) ;
//   - en HTTPS : si la protection étendue (EPA) n'est pas exigée, ce que la
//     collecte établit sous Windows avec --auth sspi en comparant une requête
//     Kerberos avec et sans liaison de canal.
//
// Un attaquant qui force l'authentification NTLM d'un contrôleur de domaine
// (PetitPotam, PrinterBug, DFSCoerce…) la relaie vers ce point et obtient un
// certificat d'authentification au nom du DC, puis un TGT et DCSync.
package enrich

import (
	"github.com/adham-baomar/rempart/internal/model"
)

// WebEnrollment est un point d'inscription web enrichi.
type WebEnrollment struct {
	URL         string   `json:"url" expr:"url"`
	Kind        string   `json:"kind" expr:"kind"`
	KindLabel   string   `json:"kindLabel" expr:"kindLabel"`
	CAName      string   `json:"caName" expr:"caName"`
	Host        string   `json:"host" expr:"host"`
	HTTPS       bool     `json:"https" expr:"https"`
	Reachable   bool     `json:"reachable" expr:"reachable"`
	Status      int      `json:"status" expr:"status"`
	Location    string   `json:"location" expr:"location"`
	AuthSchemes []string `json:"authSchemes" expr:"authSchemes"`
	NTLMOffered bool     `json:"ntlmOffered" expr:"ntlmOffered"`
	TLSVerified bool     `json:"tlsVerified" expr:"tlsVerified"`
	TLSError    string   `json:"tlsError" expr:"tlsError"`
	// EPA : required, not-required, unknown ou n/a (HTTP).
	EPA       string `json:"epa" expr:"epa"`
	EPADetail string `json:"epaDetail" expr:"epaDetail"`
	CESAuth   string `json:"cesAuth" expr:"cesAuth"`
	Error     string `json:"error" expr:"error"`
	// RelayableHTTP : HTTP avec authentification NTLM (ESC8) ;
	// RelayableHTTPS : HTTPS avec NTLM et EPA non exigée.
	RelayableHTTP  bool `json:"relayableHttp" expr:"relayableHttp"`
	RelayableHTTPS bool `json:"relayableHttps" expr:"relayableHttps"`
}

func enrichWebEnrollment(a *model.ADCS) []WebEnrollment {
	out := []WebEnrollment{}
	if a == nil {
		return out
	}
	for _, e := range a.WebEnrollment {
		w := WebEnrollment{URL: e.URL, Kind: e.Kind, CAName: e.CAName, Host: e.Host, HTTPS: e.HTTPS,
			Reachable: e.Reachable, Status: e.Status, Location: e.Location, AuthSchemes: nonNil(e.AuthSchemes),
			TLSVerified: e.TLSVerified, TLSError: e.TLSError, EPA: e.EPA, EPADetail: e.EPADetail,
			CESAuth: e.CESAuth, Error: e.Error}
		w.KindLabel = "inscription web"
		if e.Kind == model.WebEnrollmentCES {
			w.KindLabel = "service d'inscription (CES)"
		}
		for _, s := range e.AuthSchemes {
			switch lowerASCII(s) {
			case "ntlm", "negotiate":
				w.NTLMOffered = true
			}
		}
		windowsAuth := w.Reachable && w.Status == 401 && w.NTLMOffered
		w.RelayableHTTP = !w.HTTPS && windowsAuth
		w.RelayableHTTPS = w.HTTPS && windowsAuth && w.EPA == model.EPANotRequired
		out = append(out, w)
	}
	return out
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// webEnrollmentUnavailable explique pourquoi web_enrollment ne peut pas être
// évaluée, ou renvoie "".
func webEnrollmentUnavailable(snap *model.Snapshot) string {
	if snap.Meta.HasSource(model.SourceHTTPCA) {
		return ""
	}
	return "les points d'inscription web AD CS n'ont pas été sondés (source http_ca) : relancer la collecte sans --no-web-enrollment"
}
