// internal/enrich/pki.go
//
// Résilience de la PKI en environnement isolé : CRL publiées dans l'annuaire
// (collection crls) et certificats de NTAuthCertificates (collection
// ntauth_certificates).
package enrich

import (
	"fmt"
	"math"
	"math/big"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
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
	// OlderThanLDAP : CRL HTTP dont le numéro est inférieur à celui de la CRL
	// de même clé et de même sorte publiée dans l'annuaire (copie HTTP non
	// mise à jour) ; LDAPNumber est alors le numéro de l'annuaire.
	OlderThanLDAP bool   `json:"olderThanLdap" expr:"olderThanLdap"`
	LDAPNumber    string `json:"ldapNumber" expr:"ldapNumber"`
}

// PKIEndpoint est un point HTTP de CDP, d'AIA ou d'OCSP.
type PKIEndpoint struct {
	// Name : URL (nom de l'objet dans les constats).
	Name   string `json:"name" expr:"name"`
	Kind   string `json:"kind" expr:"kind"` // cdp, aia, ocsp
	CA     string `json:"ca" expr:"ca"`
	Origin string `json:"origin" expr:"origin"`
	Delta  bool   `json:"delta" expr:"delta"`
	// Reachable : une réponse HTTP a été reçue ; Status son code.
	Reachable bool `json:"reachable" expr:"reachable"`
	Status    int  `json:"status" expr:"status"`
	// ContentOK : réponse 200 dont le contenu est celui attendu (CRL signée
	// par l'autorité, certificat de l'autorité, réponse OCSP signée et
	// « successful »). Problem résume l'écart sinon.
	ContentOK bool   `json:"contentOk" expr:"contentOk"`
	Problem   string `json:"problem" expr:"problem"`
	// CDP : la CRL servie est plus ancienne que celle de l'annuaire.
	OlderThanLDAP bool `json:"olderThanLdap" expr:"olderThanLdap"`
	// OCSP : certificat de signature et jours avant son expiration (-1 si
	// inconnu, négatif si expiré).
	SignerSubject       string `json:"signerSubject" expr:"signerSubject"`
	SignerNotAfter      string `json:"signerNotAfter" expr:"signerNotAfter"`
	SignerDaysRemaining int    `json:"signerDaysRemaining" expr:"signerDaysRemaining"`
}

// enrichPKIEndpoints résume les points HTTP de la PKI. Les CRL HTTP doivent
// déjà être enrichies (crls) pour la comparaison avec l'annuaire.
func enrichPKIEndpoints(pki *model.ADCS, crls []CRL, now time.Time) []PKIEndpoint {
	if pki == nil {
		return nil
	}
	known := map[string]bool{}
	for _, c := range caCertsOf(pki) {
		known[c.SHA1] = true
	}
	older := map[string]CRL{}
	for _, c := range crls {
		if c.Source == "http" {
			older[c.Location] = c
		}
	}
	out := make([]PKIEndpoint, 0, len(pki.PKIEndpoints))
	for _, e := range pki.PKIEndpoints {
		p := PKIEndpoint{
			Name: e.URL, Kind: e.Kind, CA: e.CA, Origin: e.Origin, Delta: e.Delta,
			Reachable: e.Reachable, Status: e.Status, SignerDaysRemaining: -1,
		}
		switch {
		case !e.Reachable:
			p.Problem = "injoignable : " + e.Error
		case e.Status != 200:
			p.Problem = e.Error
		case e.ContentError != "":
			p.Problem = e.ContentError
		}
		if p.Problem == "" {
			switch e.Kind {
			case model.PKIEndpointCDP:
				p.ContentOK = true
				if c, ok := older[e.URL]; ok && c.OlderThanLDAP {
					p.OlderThanLDAP = true
					p.Problem = fmt.Sprintf("CRL n° %s, plus ancienne que celle de l'annuaire (n° %s)", c.CRLNumber, c.LDAPNumber)
				}
			case model.PKIEndpointAIA:
				switch {
				case e.IssuerCertSHA1 != "" && e.ContentSHA1 == e.IssuerCertSHA1:
					p.ContentOK = true
				case e.IssuerCertSHA1 == "" && known[e.ContentSHA1]:
					p.ContentOK = true
				default:
					p.Problem = "sert le certificat " + e.ContentSHA1 + ", pas celui de l'autorité"
				}
			case model.PKIEndpointOCSP:
				p.ContentOK = e.ResponseVerified
				if !p.ContentOK {
					p.Problem = "réponse OCSP non vérifiée"
				}
				p.SignerSubject, p.SignerNotAfter = e.SignerSubject, formatDate(e.SignerNotAfter)
				if !e.SignerNotAfter.IsZero() {
					p.SignerDaysRemaining = int(math.Floor(e.SignerNotAfter.Sub(now).Hours() / 24))
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// caCertsOf rassemble les certificats d'autorité de l'annuaire.
func caCertsOf(pki *model.ADCS) []model.Certificate {
	var out []model.Certificate
	for _, es := range pki.EnrollmentServices {
		out = append(out, es.Certificates...)
	}
	for _, list := range [][]model.CAObject{pki.RootCAs, pki.AIACAs} {
		for _, ca := range list {
			out = append(out, ca.Certificates...)
		}
	}
	return out
}

// pkiEndpointsUnavailable explique pourquoi pki_endpoints ne peut être évaluée.
func pkiEndpointsUnavailable(snap *model.Snapshot) string {
	if !snap.Meta.HasSource(model.SourceHTTPPKI) {
		return "points HTTP de la PKI non sondés (collecte sans --probe pki, snapshot antérieur à la v1.8 ou sonde en échec)"
	}
	return ""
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
		if c.URL != "" {
			e.Source, e.Location = "http", c.URL
		}
		out = append(out, e)
	}
	// Copie HTTP plus ancienne que l'annuaire : même clé (certificat
	// vérificateur) et même sorte.
	ldapNumber := map[string]*big.Int{}
	for _, c := range pki.CRLs {
		if c.URL == "" && c.IssuerCertSHA1 != "" {
			if n, ok := new(big.Int).SetString(c.Number, 16); ok {
				k := c.IssuerCertSHA1 + "|" + c.Kind
				if cur := ldapNumber[k]; cur == nil || n.Cmp(cur) > 0 {
					ldapNumber[k] = n
				}
			}
		}
	}
	for i, c := range pki.CRLs {
		if c.URL == "" || c.IssuerCertSHA1 == "" {
			continue
		}
		n, ok := new(big.Int).SetString(c.Number, 16)
		l := ldapNumber[c.IssuerCertSHA1+"|"+c.Kind]
		if ok && l != nil && n.Cmp(l) < 0 {
			out[i].OlderThanLDAP, out[i].LDAPNumber = true, strings.ToUpper(l.Text(16))
		}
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
	enterpriseByCN := map[string]string{}      // nom commun -> autorité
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
			if cn := commonNameOf(c.Subject); cn != "" {
				enterpriseByCN[strings.ToLower(cn)] = name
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
		case enterpriseByCN[strings.ToLower(commonNameOf(c.Subject))] != "":
			n.Origin = "même nom que l'autorité d'entreprise " + enterpriseByCN[strings.ToLower(commonNameOf(c.Subject))] +
				", mais autre certificat (ni actuel ni publié sous CN=AIA : ancienne installation ?)"
		case directory[c.SHA1]:
			n.Origin = "autorité racine ou AIA de l'annuaire, sans service d'inscription"
		default:
			n.Origin = "autorité inconnue de l'annuaire"
		}
		out = append(out, n)
	}
	return out
}

// commonNameOf extrait le CN d'un sujet au format « CN=x,OU=y,… » ("" sinon).
func commonNameOf(subject string) string {
	for _, part := range strings.Split(subject, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(k, "CN") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// crlsUnavailable explique pourquoi la collection crls ne peut être évaluée.
func crlsUnavailable(snap *model.Snapshot) string {
	if !snap.Meta.HasSource(model.SourceLDAPCDP) {
		return "CRL de l'annuaire non collectées (snapshot antérieur à la v1.8 ou lecture de CN=CDP en échec)"
	}
	return ""
}
