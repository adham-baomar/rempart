// internal/model/crl.go
//
// Listes de révocation (CRL) publiées dans l'annuaire, sous
// CN=CDP,CN=Public Key Services,CN=Services de la partition de configuration.
//
// En environnement isolé (sans accès Internet ni serveur HTTP joignable par
// tous les postes), la copie LDAP est souvent la seule que les clients peuvent
// récupérer : une CRL expirée y bloque l'ouverture de session par carte à puce
// ou PKINIT et l'accès aux services TLS internes.
//
// Seul un résumé est conservé (pas le DER, qui peut peser plusieurs Mo) : la
// signature est vérifiée à la collecte contre les certificats d'autorité lus
// dans le même conteneur Public Key Services.
package model

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"time"
)

// Sortes de CRL.
const (
	CRLKindBase  = "base"
	CRLKindDelta = "delta"
)

var (
	// oidNextCRLPublish : szOID_CRL_NEXT_PUBLISH, date à laquelle l'autorité
	// publiera la CRL suivante (avant NextUpdate, la différence étant le
	// chevauchement CRLOverlapPeriod).
	oidNextCRLPublish = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 4}
	// oidDeltaCRLIndicator : extension qui marque une CRL delta (RFC 5280 §5.2.4).
	oidDeltaCRLIndicator = asn1.ObjectIdentifier{2, 5, 29, 27}
)

// CRL résume une liste de révocation lue dans un objet cRLDistributionPoint.
type CRL struct {
	// DN de l'objet cRLDistributionPoint, son nom (nom de clé de l'autorité :
	// « SubCA01 », « SubCA01(1) » après renouvellement) et le serveur sous
	// lequel il est rangé (CN=<hôte>,CN=CDP).
	DN   string `json:"dn"`
	Name string `json:"name"`
	Host string `json:"host"`
	// Kind : base (certificateRevocationList) ou delta (deltaRevocationList).
	Kind               string     `json:"kind"`
	Issuer             string     `json:"issuer,omitempty"`
	Number             string     `json:"number,omitempty"`
	ThisUpdate         time.Time  `json:"this_update"`
	NextUpdate         time.Time  `json:"next_update"`
	NextPublish        *time.Time `json:"next_publish,omitempty"`
	Entries            int        `json:"entries"`
	SignatureAlgorithm string     `json:"signature_algorithm,omitempty"`
	// IssuerCertSHA1 : empreinte du certificat d'autorité dont la clé a
	// vérifié la signature ; vide si aucun certificat connu ne la vérifie.
	IssuerCertSHA1 string `json:"issuer_cert_sha1,omitempty"`
	// IssuerNotAfter : fin de validité de ce certificat d'autorité.
	IssuerNotAfter time.Time `json:"issuer_not_after,omitzero"`
	// ParseError : le DER n'a pas pu être décodé ; les autres champs, hors
	// identification de l'objet, sont alors vides.
	ParseError string `json:"parse_error,omitempty"`
	// Size : taille du DER en octets.
	Size int `json:"size"`
	// URL : adresse HTTP d'où vient la CRL ; vide pour une CRL de l'annuaire.
	URL string `json:"url,omitempty"`
}

// Sortes de points de publication HTTP de la PKI.
const (
	PKIEndpointCDP  = "cdp"
	PKIEndpointAIA  = "aia"
	PKIEndpointOCSP = "ocsp"
)

// PKIEndpoint est un point HTTP de CDP, d'AIA ou d'OCSP sondé en lecture
// seule (GET sans authentification).
type PKIEndpoint struct {
	Kind string `json:"kind"`
	URL  string `json:"url"`
	// CA : autorité dont le point publie la CRL, le certificat ou le statut
	// de révocation (nom commun du certificat) ; Origin : d'où vient l'URL
	// (« registre de <autorité> » ou « certificat de <autorité> »).
	CA     string `json:"ca"`
	Origin string `json:"origin"`
	// IssuerCertSHA1 : certificat de l'autorité attendu (clé qui signe la CRL
	// ou les réponses OCSP, certificat que l'AIA doit servir).
	IssuerCertSHA1 string `json:"issuer_cert_sha1,omitempty"`
	Reachable      bool   `json:"reachable"`
	Status         int    `json:"status,omitempty"`
	Error          string `json:"error,omitempty"`
	// ContentError : contenu illisible (CRL ou certificat non décodé,
	// signature non vérifiée, réponse OCSP invalide).
	ContentError string `json:"content_error,omitempty"`
	// CRLNumber : numéro de la CRL servie par un point CDP.
	CRLNumber string `json:"crl_number,omitempty"`
	// Delta : point CDP de la CRL delta (variable %9).
	Delta bool `json:"delta,omitempty"`
	// ContentSHA1 : empreinte du certificat servi par un point AIA.
	ContentSHA1 string `json:"content_sha1,omitempty"`
	// OCSP : statut de la réponse (« successful », « unauthorized »…) et
	// certificat qui l'a signée.
	OCSPStatus     string    `json:"ocsp_status,omitempty"`
	SignerSubject  string    `json:"signer_subject,omitempty"`
	SignerSHA1     string    `json:"signer_sha1,omitempty"`
	SignerNotAfter time.Time `json:"signer_not_after,omitzero"`
	// ResponseVerified : réponse OCSP dont la signature est vérifiée.
	ResponseVerified bool `json:"response_verified,omitempty"`
}

// MinCRLSize : en dessous, la valeur est un marqueur de place (un octet nul
// que certutil écrit dans deltaRevocationList quand aucune delta n'est
// publiée), pas une CRL.
const MinCRLSize = 16

// ParseCRL décode une CRL DER et vérifie sa signature contre les certificats
// d'autorité candidats. Une erreur de décodage n'est pas fatale : elle est
// conservée dans ParseError.
func ParseCRL(der []byte, kind string, candidates []Certificate) CRL {
	c := CRL{Kind: kind, Size: len(der)}
	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		c.ParseError = err.Error()
		return c
	}
	c.Issuer = rl.Issuer.String()
	if rl.Number != nil {
		c.Number = strings.ToUpper(rl.Number.Text(16))
	}
	c.ThisUpdate, c.NextUpdate = rl.ThisUpdate.UTC(), rl.NextUpdate.UTC()
	c.Entries = len(rl.RevokedCertificateEntries)
	c.SignatureAlgorithm = rl.SignatureAlgorithm.String()
	for _, ext := range rl.Extensions {
		switch {
		case ext.Id.Equal(oidDeltaCRLIndicator):
			c.Kind = CRLKindDelta
		case ext.Id.Equal(oidNextCRLPublish):
			var t time.Time
			if rest, err := asn1.Unmarshal(ext.Value, &t); err == nil && len(rest) == 0 {
				t = t.UTC()
				c.NextPublish = &t
			}
		}
	}
	seen := map[string]bool{}
	for _, cand := range candidates {
		if len(cand.Raw) == 0 || seen[cand.SHA1] {
			continue
		}
		seen[cand.SHA1] = true
		x, err := x509.ParseCertificate(cand.Raw)
		if err != nil || !bytes.Equal(x.RawSubject, rl.RawIssuer) {
			continue
		}
		if rl.CheckSignatureFrom(x) == nil {
			c.IssuerCertSHA1, c.IssuerNotAfter = cand.SHA1, x.NotAfter.UTC()
			break
		}
	}
	return c
}
