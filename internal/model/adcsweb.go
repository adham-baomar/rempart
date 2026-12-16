// internal/model/adcsweb.go
//
// Points d'inscription web AD CS (ESC8) : inscription web des autorités
// (http(s)://<autorité>/certsrv/) et services d'inscription de certificats
// (CES, attribut msPKI-Enrollment-Servers des autorités), sondés en HTTP
// (source http_ca, SourceHTTPCA : protection étendue testée sous Windows avec
// --auth sspi).
package model

// Types de point d'inscription web.
const (
	WebEnrollmentCertsrv = "certsrv" // inscription web (IIS, /certsrv/)
	WebEnrollmentCES     = "ces"     // service d'inscription de certificats
)

// États de la protection étendue (EPA, liaison de canal) d'un point HTTPS.
const (
	EPARequired    = "required"     // requête sans liaison de canal refusée
	EPANotRequired = "not-required" // requête sans liaison de canal acceptée
	EPAUnknown     = "unknown"      // non testée ou résultat inexploitable
	EPANA          = "n/a"          // HTTP : pas de TLS, donc pas de liaison
)

// WebEnrollmentEndpoint est un point d'inscription web sondé.
type WebEnrollmentEndpoint struct {
	URL    string `json:"url"`
	Kind   string `json:"kind"`              // certsrv ou ces
	CAName string `json:"ca_name,omitempty"` // autorité dont il dépend
	Host   string `json:"host"`
	HTTPS  bool   `json:"https"`
	// Reachable : une réponse HTTP a été reçue ; Status : son code (requête
	// sans authentification) ; Location : cible d'une redirection.
	Reachable bool   `json:"reachable"`
	Status    int    `json:"status,omitempty"`
	Location  string `json:"location,omitempty"`
	// AuthSchemes : schémas proposés par WWW-Authenticate (NTLM, Negotiate,
	// Kerberos, Basic…), dans l'ordre reçu.
	AuthSchemes []string `json:"auth_schemes,omitempty"`
	// TLSVerified : certificat du serveur valide (chaîne et nom) ; sinon
	// TLSError en donne la raison.
	TLSVerified bool   `json:"tls_verified,omitempty"`
	TLSError    string `json:"tls_error,omitempty"`
	// EPA : required, not-required, unknown ou n/a ; EPADetail : explication.
	EPA       string `json:"epa,omitempty"`
	EPADetail string `json:"epa_detail,omitempty"`
	// CESAuth : type d'authentification annoncé pour un CES (msPKI-Enrollment-Servers).
	CESAuth string `json:"ces_auth,omitempty"`
	Error   string `json:"error,omitempty"`
}
