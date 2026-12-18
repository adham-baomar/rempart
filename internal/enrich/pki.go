// internal/enrich/pki.go
//
// Résilience de la PKI en environnement isolé : CRL publiées dans l'annuaire
// (collection crls) et certificats de NTAuthCertificates (collection
// ntauth_certificates).
package enrich

import (
	"math"
	"strings"
	"time"

	"github.com/adham75/rempart/internal/model"
)

// PublishGrace : retard toléré après la date « Next CRL Publish » avant de
// considérer la publication en retard (réplication de la partition de
// configuration, horloges).
const PublishGrace = 2 * time.Hour

// CRL est une liste de révocation publiée dans l'annuaire.
type CRL struct {
	Name              string `json:"name" expr:"name"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`
	Host              string `json:"host" expr:"host"`
	Kind              string `json:"kind" expr:"kind"` // base, delta
	Issuer            string `json:"issuer" expr:"issuer"`
	CRLNumber         string `json:"crlNumber" expr:"crlNumber"`
	Entries           int    `json:"entries" expr:"entries"`
	// Source et Location : d'où vient la CRL (« ldap » et DN de l'objet, en
	// prévision des CRL lues par HTTP).
	Source   string `json:"source" expr:"source"`
	Location string `json:"location" expr:"location"`
	// Parsed : le DER a été décodé ; ParseError sinon.
	Parsed     bool   `json:"parsed" expr:"parsed"`
	ParseError string `json:"parseError" expr:"parseError"`
	// SignatureVerified : la signature est vérifiée par un certificat
	// d'autorité de l'annuaire ; IssuerActive si ce certificat est en outre
	// encore valide (sinon la CRL ne sert plus à rien).
	SignatureVerified bool   `json:"signatureVerified" expr:"signatureVerified"`
	IssuerActive      bool   `json:"issuerActive" expr:"issuerActive"`
	IssuerCertSHA1    string `json:"issuerCertSha1" expr:"issuerCertSha1"`
	// Dates au format « 2006-01-02 15:04 UTC » ; NextPublish est vide si la
	// CRL ne porte pas l'extension Next CRL Publish.
	ThisUpdate     string `json:"thisUpdate" expr:"thisUpdate"`
	NextUpdate     string `json:"nextUpdate" expr:"nextUpdate"`
	NextPublish    string `json:"nextPublish" expr:"nextPublish"`
	HasNextPublish bool   `json:"hasNextPublish" expr:"hasNextPublish"`
	// HoursRemaining : heures entières jusqu'à NextUpdate à la date de la
	// collecte (négatif si expirée).
	HoursRemaining int  `json:"hoursRemaining" expr:"hoursRemaining"`
	Expired        bool `json:"expired" expr:"expired"`
	// PublishOverdue : la date Next CRL Publish est dépassée de plus de
	// PublishGrace : l'autorité n'a pas republié (service arrêté, autorité
	// hors ligne oubliée, publication LDAP en échec).
	PublishOverdue bool `json:"publishOverdue" expr:"publishOverdue"`
}

// NTAuthCertificate est un certificat de NTAuthCertificates.
type NTAuthCertificate struct {
	// Name : sujet du certificat (empreinte s'il est illisible).
	Name     string `json:"name" expr:"name"`
	Subject  string `json:"subject" expr:"subject"`
	SHA1     string `json:"sha1" expr:"sha1"`
	NotAfter string `json:"notAfter" expr:"notAfter"`
	Expired  bool   `json:"expired" expr:"expired"`
	// EnterpriseCA : autorité d'entreprise de la forêt à laquelle il
	// appartient (certificat actuel ou ancien certificat publié sous CN=AIA
	// avec le même sujet), vide sinon.
	EnterpriseCA string `json:"enterpriseCa" expr:"enterpriseCa"`
	// Origin : « autorité d'entreprise », « autorité racine ou AIA de
	// l'annuaire » ou « inconnue de l'annuaire ».
	Origin string `json:"origin" expr:"origin"`
}

const dateLayout = "2006-01-02 15:04 UTC"

func formatDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(dateLayout)
}

// enrichCRLs résume les CRL de l'annuaire à la date de la collecte.
func enrichCRLs(pki *model.ADCS, now time.Time) []CRL {
	if pki == nil {
		return nil
	}
	out := make([]CRL, 0, len(pki.CRLs))
	for _, c := range pki.CRLs {
		e := CRL{
			Name: c.Name, DistinguishedName: c.DN, Host: c.Host, Kind: c.Kind, Issuer: c.Issuer,
			CRLNumber: c.Number, Entries: c.Entries, Source: "ldap", Location: "ldap:///" + c.DN,
			Parsed: c.ParseError == "", ParseError: c.ParseError,
			SignatureVerified: c.IssuerCertSHA1 != "", IssuerCertSHA1: c.IssuerCertSHA1,
		}
		if e.Issuer == "" {
			e.Issuer = c.Name
		}
		if e.Parsed {
			e.IssuerActive = e.SignatureVerified && (c.IssuerNotAfter.IsZero() || now.Before(c.IssuerNotAfter))
			e.ThisUpdate, e.NextUpdate = formatDate(c.ThisUpdate), formatDate(c.NextUpdate)
			if !c.NextUpdate.IsZero() {
				e.HoursRemaining = int(math.Floor(c.NextUpdate.Sub(now).Hours()))
				e.Expired = !now.Before(c.NextUpdate)
			}
			if c.NextPublish != nil {
				e.HasNextPublish, e.NextPublish = true, formatDate(*c.NextPublish)
				e.PublishOverdue = now.After(c.NextPublish.Add(PublishGrace))
			}
		}
		out = append(out, e)
	}
	return out
}

// enrichNTAuth classe les certificats de NTAuthCertificates.
func enrichNTAuth(pki *model.ADCS, now time.Time) []NTAuthCertificate {
	if pki == nil || pki.NTAuth == nil {
		return []NTAuthCertificate{}
	}
	enterprise := map[string]string{}          // SHA1 -> autorité
	enterpriseBySubject := map[string]string{} // sujet -> autorité
	for _, es := range pki.EnrollmentServices {
		name := es.CAName
		if name == "" {
			name = es.Name
		}
		for _, c := range es.Certificates {
			enterprise[c.SHA1] = name
			if c.Subject != "" {
				enterpriseBySubject[strings.ToLower(c.Subject)] = name
			}
		}
	}
	directory := map[string]bool{} // racines et AIA
	for _, list := range [][]model.CAObject{pki.RootCAs, pki.AIACAs} {
		for _, ca := range list {
			for _, c := range ca.Certificates {
				directory[c.SHA1] = true
				// Ancienne clé d'une autorité d'entreprise : publiée sous AIA
				// avec le même sujet que son certificat actuel.
				if name, ok := enterpriseBySubject[strings.ToLower(c.Subject)]; ok && c.Subject != "" {
					if _, known := enterprise[c.SHA1]; !known {
						enterprise[c.SHA1] = name
					}
				}
			}
		}
	}
	out := make([]NTAuthCertificate, 0, len(pki.NTAuth.Certificates))
	for _, c := range pki.NTAuth.Certificates {
		n := NTAuthCertificate{
			Subject: c.Subject, SHA1: c.SHA1, NotAfter: formatDate(c.NotAfter), Expired: c.Expired(now),
			EnterpriseCA: enterprise[c.SHA1],
		}
		if n.Subject == "" {
			n.Subject = c.SHA1
		}
		n.Name = n.Subject
		switch {
		case n.EnterpriseCA != "":
			n.Origin = "autorité d'entreprise " + n.EnterpriseCA
		case directory[c.SHA1]:
			n.Origin = "autorité racine ou AIA de l'annuaire, sans service d'inscription"
		default:
			n.Origin = "autorité inconnue de l'annuaire"
		}
		out = append(out, n)
	}
	return out
}

// crlsUnavailable explique pourquoi la collection crls ne peut être évaluée.
func crlsUnavailable(snap *model.Snapshot) string {
	if !snap.Meta.HasSource(model.SourceLDAPCDP) {
		return "CRL de l'annuaire non collectées (snapshot antérieur à la v1.8 ou lecture de CN=CDP en échec)"
	}
	return ""
}
