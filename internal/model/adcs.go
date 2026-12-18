// internal/model/adcs.go
//
// Services de certificats Active Directory (AD CS), tels que publiés dans
// CN=Public Key Services,CN=Services de la partition de configuration :
//
//	CN=Certificate Templates      modèles de certificats (pKICertificateTemplate)
//	CN=Enrollment Services        autorités d'entreprise (pKIEnrollmentService)
//	CN=Certification Authorities  autorités racines approuvées par la forêt
//	CN=AIA                        autorités intermédiaires publiées
//	CN=NTAuthCertificates         autorités habilitées à émettre des certificats
//	                              d'ouverture de session (PKINIT, Schannel)
//	CN=OID                        stratégies d'émission (msPKI-Enterprise-Oid)
//
// Ce fichier ne contient que des données brutes et des accesseurs simples. Le
// calcul des droits d'inscription effectifs et des modèles publiés relève de
// l'enrichissement (internal/enrich), en Phase 4c.
//
// Les constantes viennent de [MS-CRTD] §2.26 à §2.28.
package model

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // empreinte SHA-1 : identifiant usuel des certificats Windows, pas un usage cryptographique
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// ADCS regroupe la configuration AD CS de la forêt.
type ADCS struct {
	// Installed est faux si le conteneur Public Key Services n'existe pas.
	Installed          bool                `json:"installed"`
	Templates          []CertTemplate      `json:"templates"`
	EnrollmentServices []EnrollmentService `json:"enrollment_services"`
	RootCAs            []CAObject          `json:"root_cas"`
	AIACAs             []CAObject          `json:"aia_cas"`
	NTAuth             *CAObject           `json:"ntauth,omitempty"`
	IssuancePolicies   []IssuancePolicy    `json:"issuance_policies"`
	// WebEnrollment : points d'inscription web sondés (source http_ca),
	// nil s'ils ne l'ont pas été.
	WebEnrollment []WebEnrollmentEndpoint `json:"web_enrollment,omitempty"`
	// Containers sont les conteneurs de Public Key Services (lui compris) avec
	// leur descripteur : un droit d'écriture sur l'un d'eux suffit à créer un
	// modèle ou une autorité malveillants (ESC5).
	Containers []Object `json:"containers"`
	// CRLs : listes de révocation publiées sous CN=CDP (source ldap_cdp) ;
	// CDPRead est vrai si ce conteneur a été lu (absent compris).
	CRLs    []CRL `json:"crls,omitempty"`
	CDPRead bool  `json:"cdp_read,omitempty"`
	// PKIEndpoints : points HTTP de CDP, AIA et OCSP sondés (source http_pki),
	// nil s'ils ne l'ont pas été. Les CRL lues par HTTP rejoignent CRLs.
	PKIEndpoints []PKIEndpoint `json:"pki_endpoints,omitempty"`
}

// Drapeaux de msPKI-Certificate-Name-Flag ([MS-CRTD] §2.28).
const (
	CertNameEnrolleeSuppliesSubject        uint32 = 0x00000001
	CertNameOldCertSuppliesSubjectAndAlt   uint32 = 0x00000008
	CertNameEnrolleeSuppliesSubjectAltName uint32 = 0x00010000
	CertNameSubjectAltRequireDomainDNS     uint32 = 0x00400000
	CertNameSubjectAltRequireSPN           uint32 = 0x00800000
	CertNameSubjectAltRequireDirectoryGUID uint32 = 0x01000000
	CertNameSubjectAltRequireUPN           uint32 = 0x02000000
	CertNameSubjectAltRequireEmail         uint32 = 0x04000000
	CertNameSubjectAltRequireDNS           uint32 = 0x08000000
	CertNameSubjectRequireDNSAsCN          uint32 = 0x10000000
	CertNameSubjectRequireEmail            uint32 = 0x20000000
	CertNameSubjectRequireCommonName       uint32 = 0x40000000
	CertNameSubjectRequireDirectoryPath    uint32 = 0x80000000
)

// Drapeaux de msPKI-Enrollment-Flag ([MS-CRTD] §2.26).
const (
	EnrollIncludeSymmetricAlgorithms   uint32 = 0x00000001
	EnrollPendAllRequests              uint32 = 0x00000002 // approbation d'un gestionnaire
	EnrollPublishToKRAContainer        uint32 = 0x00000004
	EnrollPublishToDS                  uint32 = 0x00000008
	EnrollAutoEnrollmentCheckUserDS    uint32 = 0x00000010
	EnrollAutoEnrollment               uint32 = 0x00000020
	EnrollPreviousApprovalValidate     uint32 = 0x00000040
	EnrollUserInteractionRequired      uint32 = 0x00000100
	EnrollRemoveInvalidCertificate     uint32 = 0x00000400
	EnrollAllowEnrollOnBehalfOf        uint32 = 0x00000800
	EnrollAddOCSPNoCheck               uint32 = 0x00001000
	EnrollNoRevocationInfoInCerts      uint32 = 0x00004000
	EnrollIncludeBasicConstraintsForEE uint32 = 0x00008000
	EnrollIssuancePoliciesFromRequest  uint32 = 0x00020000
	EnrollSkipAutoRenewal              uint32 = 0x00040000
	EnrollNoSecurityExtension          uint32 = 0x00080000 // pas d'extension SID (ESC9)
)

// Drapeaux de msPKI-Private-Key-Flag ([MS-CRTD] §2.27), ceux utiles à l'audit.
const (
	PrivateKeyExportable             uint32 = 0x00000010
	PrivateKeyStrongProtection       uint32 = 0x00000020
	PrivateKeyRequireAlternateSigAlg uint32 = 0x00000040
	PrivateKeyRequireSameKeyRenewal  uint32 = 0x00000080
)

// Utilisations étendues (EKU) et stratégies d'application notables.
const (
	EKUServerAuth              = "1.3.6.1.5.5.7.3.1"
	EKUClientAuth              = "1.3.6.1.5.5.7.3.2"
	EKUPKINITClientAuth        = "1.3.6.1.5.2.3.4"
	EKUSmartCardLogon          = "1.3.6.1.4.1.311.20.2.2"
	EKUAnyPurpose              = "2.5.29.37.0"
	EKUCertificateRequestAgent = "1.3.6.1.4.1.311.20.2.1"
)

// AuthenticationEKUs permettent l'authentification d'un compte auprès d'AD.
var AuthenticationEKUs = []string{EKUClientAuth, EKUPKINITClientAuth, EKUSmartCardLogon, EKUAnyPurpose}

// CertTemplate est un modèle de certificat.
type CertTemplate struct {
	Object
	DisplayName   string `json:"display_name,omitempty"`
	OID           string `json:"oid,omitempty"` // msPKI-Cert-Template-OID
	SchemaVersion int    `json:"schema_version"`
	Revision      int    `json:"revision"`       // revision (majeure)
	MinorRevision int    `json:"minor_revision"` // msPKI-Template-Minor-Revision
	Flags         uint32 `json:"flags"`          // flags (CT_FLAG_* généraux)

	CertificateNameFlag uint32 `json:"certificate_name_flag"`
	EnrollmentFlag      uint32 `json:"enrollment_flag"`
	PrivateKeyFlag      uint32 `json:"private_key_flag"`

	// RASignature est le nombre de signatures d'agent d'inscription exigées.
	RASignature           int      `json:"ra_signature"`
	RAApplicationPolicies []string `json:"ra_application_policies,omitempty"`
	RAIssuancePolicies    []string `json:"ra_issuance_policies,omitempty"`

	ExtendedKeyUsage    []string `json:"extended_key_usage,omitempty"`   // pKIExtendedKeyUsage
	ApplicationPolicies []string `json:"application_policies,omitempty"` // msPKI-Certificate-Application-Policy
	IssuancePolicies    []string `json:"issuance_policies,omitempty"`    // msPKI-Certificate-Policy

	MinimalKeySize int           `json:"minimal_key_size,omitempty"`
	Validity       time.Duration `json:"validity_ns,omitempty"` // pKIExpirationPeriod
	RenewalPeriod  time.Duration `json:"renewal_ns,omitempty"`  // pKIOverlapPeriod
}

// EnrolleeSuppliesSubject indique que le demandeur fournit le sujet ou le SAN.
func (t CertTemplate) EnrolleeSuppliesSubject() bool {
	return t.CertificateNameFlag&(CertNameEnrolleeSuppliesSubject|CertNameEnrolleeSuppliesSubjectAltName) != 0
}

// RequiresManagerApproval indique que les demandes restent en attente.
func (t CertTemplate) RequiresManagerApproval() bool {
	return t.EnrollmentFlag&EnrollPendAllRequests != 0
}

// NoSecurityExtension indique l'absence d'extension de sécurité SID (ESC9).
func (t CertTemplate) NoSecurityExtension() bool {
	return t.EnrollmentFlag&EnrollNoSecurityExtension != 0
}

// EffectiveEKUs renvoie les utilisations réellement inscrites dans les
// certificats émis : msPKI-Certificate-Application-Policy pour un modèle de
// schéma 2 ou plus quand elle est renseignée, pKIExtendedKeyUsage sinon. Une
// liste vide signifie « tout usage » pour Windows.
func (t CertTemplate) EffectiveEKUs() []string {
	if t.SchemaVersion >= 2 && len(t.ApplicationPolicies) > 0 {
		return t.ApplicationPolicies
	}
	return t.ExtendedKeyUsage
}

// AllowsAuthentication indique que les certificats émis permettent de
// s'authentifier auprès d'AD : un EKU d'authentification, Any Purpose, ou
// aucun EKU.
func (t CertTemplate) AllowsAuthentication() bool {
	ekus := t.EffectiveEKUs()
	if len(ekus) == 0 {
		return true
	}
	for _, e := range ekus {
		if slices.Contains(AuthenticationEKUs, e) {
			return true
		}
	}
	return false
}

// IsEnrollmentAgent indique un modèle d'agent d'inscription (ESC3).
func (t CertTemplate) IsEnrollmentAgent() bool {
	return slices.Contains(t.EffectiveEKUs(), EKUCertificateRequestAgent)
}

// EnrollmentService est une autorité de certification d'entreprise.
type EnrollmentService struct {
	Object
	CAName       string `json:"ca_name"` // cn : nom de l'autorité
	DisplayName  string `json:"display_name,omitempty"`
	DNSHostName  string `json:"dns_host_name,omitempty"`
	Flags        uint32 `json:"flags"`
	CACertSubjDN string `json:"ca_certificate_dn,omitempty"`
	// EnrollmentServers : msPKI-Enrollment-Servers, services d'inscription de
	// certificats (CES) annoncés par l'autorité, « priorité\nauth\nrenouvellement
	// seul\nURL » par valeur.
	EnrollmentServers []string `json:"enrollment_servers,omitempty"`
	// Templates contient les noms (cn) des modèles publiés par cette autorité.
	Templates    []string      `json:"templates"`
	Certificates []Certificate `json:"certificates"`
	// Registry : configuration lue dans le registre de l'autorité (source
	// rpc_registry), nil si elle n'a pas été demandée.
	Registry *CARegistry `json:"registry,omitempty"`
}

// CARegistry est la configuration d'une autorité lue dans son registre
// (HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>).
type CARegistry struct {
	Host string `json:"host"`
	// ActivePolicy : module de stratégie actif (PolicyModules\Active).
	ActivePolicy string `json:"active_policy,omitempty"`
	// EditFlags et RequestDisposition : valeurs du module de stratégie actif.
	EditFlags          uint32 `json:"edit_flags"`
	RequestDisposition uint32 `json:"request_disposition"`
	// DisableExtensionList : OID des extensions que l'autorité n'émet plus.
	DisableExtensionList []string `json:"disable_extension_list,omitempty"`
	InterfaceFlags       uint32   `json:"interface_flags"`
	// Security : descripteur de l'autorité (droits ManageCA, ManageCertificates,
	// Enroll…), au format auto-relatif.
	Security []byte `json:"security,omitempty"`
	// EnrollmentAgentRights : restrictions des agents d'inscription (descripteur
	// à ACE de rappel) ; vide si aucune restriction n'est définie.
	EnrollmentAgentRights []byte `json:"enrollment_agent_rights,omitempty"`
	// RoleSeparationEnabled : séparation des rôles imposée (certutil -setreg
	// CA\RoleSeparationEnabled 1) ; 0 si la valeur est absente.
	RoleSeparationEnabled uint32 `json:"role_separation_enabled"`
	// AuditFilter : événements d'audit de l'autorité (127 = les sept catégories).
	AuditFilter uint32 `json:"audit_filter"`
	// Périodes de publication des CRL (« Weeks », « Days », « Hours »…), 0 si
	// la valeur est absente.
	CRLPeriod           string `json:"crl_period,omitempty"`
	CRLPeriodUnits      uint32 `json:"crl_period_units,omitempty"`
	CRLDeltaPeriod      string `json:"crl_delta_period,omitempty"`
	CRLDeltaPeriodUnits uint32 `json:"crl_delta_period_units,omitempty"`
	// Emplacements de publication (« drapeaux:URL » avec variables %1…%11) :
	// CRLPublicationURLs pour les CRL, CACertPublicationURLs pour le
	// certificat de l'autorité (AIA) et l'OCSP.
	CRLPublicationURLs    []string `json:"crl_publication_urls,omitempty"`
	CACertPublicationURLs []string `json:"cacert_publication_urls,omitempty"`
	// Extended : les valeurs ci-dessus ont été lues (collecte v1.8 ou plus) ;
	// faux pour un snapshot plus ancien.
	Extended bool   `json:"extended,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Drapeaux du registre de l'autorité (valeurs de certsrv.h, reprises par
// Certify et Certipy).
const (
	// EditfAttributeSubjectAltName2 : le demandeur peut fournir un SAN dans les
	// attributs de la requête, pour tout modèle (ESC6).
	EditfAttributeSubjectAltName2 uint32 = 0x00040000
	// RequestDispositionPending : les requêtes restent en attente d'approbation.
	RequestDispositionPending uint32 = 0x00000100
	// InterfaceFlagEnforceEncryptICertRequest : l'interface RPC ICertRequest
	// exige le chiffrement (sans lui, relais NTLM possible : ESC11).
	InterfaceFlagEnforceEncryptICertRequest uint32 = 0x00000200
	// OIDNTDSCASecurityExt : extension de sécurité (SID du demandeur) ; la
	// désactiver sur l'autorité désactive le mappage fort (ESC16).
	OIDNTDSCASecurityExt = "1.3.6.1.4.1.311.25.2"
)

// Droits sur une autorité (descripteur Security du registre).
const (
	CAManageCA           uint32 = 0x0001
	CAManageCertificates uint32 = 0x0002
	CAAuditor            uint32 = 0x0004
	CAOperator           uint32 = 0x0008
	CARead               uint32 = 0x0100
	CAEnroll             uint32 = 0x0200
)

// Publishes indique si l'autorité publie le modèle de ce nom.
func (e EnrollmentService) Publishes(template string) bool {
	return slices.ContainsFunc(e.Templates, func(s string) bool { return strings.EqualFold(s, template) })
}

// CAObject est un objet certificationAuthority (racine, AIA ou NTAuth).
type CAObject struct {
	Object
	Certificates []Certificate `json:"certificates"`
}

// IssuancePolicy est une stratégie d'émission (msPKI-Enterprise-Oid). Un lien
// vers un groupe (msDS-OIDToGroupLink) donne l'appartenance à ce groupe à tout
// porteur d'un certificat incluant la stratégie (ESC13).
type IssuancePolicy struct {
	Object
	DisplayName string `json:"display_name,omitempty"`
	OID         string `json:"oid"`
	Flags       uint32 `json:"flags"`
	GroupLink   string `json:"group_link,omitempty"`
}

// Certificate résume un certificat X.509 publié dans l'annuaire.
type Certificate struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SerialNumber       string    `json:"serial_number"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	SHA1               string    `json:"sha1"` // empreinte affichée par Windows
	SHA256             string    `json:"sha256"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	PublicKeyBits      int       `json:"public_key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`
	// ParseError est renseignée si le DER n'a pas pu être décodé ; seules les
	// empreintes sont alors fiables.
	ParseError string `json:"parse_error,omitempty"`
	Raw        []byte `json:"raw"` // DER, encodé en base64 dans le JSON
}

// ParseCertificate décode un certificat DER. Une erreur de décodage n'est pas
// fatale : elle est conservée dans ParseError avec les empreintes.
func ParseCertificate(der []byte) Certificate {
	s1 := sha1.Sum(der) //nolint:gosec
	s256 := sha256.Sum256(der)
	c := Certificate{
		SHA1:   strings.ToUpper(hex.EncodeToString(s1[:])),
		SHA256: strings.ToUpper(hex.EncodeToString(s256[:])),
		Raw:    append([]byte(nil), der...),
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		c.ParseError = err.Error()
		return c
	}
	c.Subject = x.Subject.String()
	c.Issuer = x.Issuer.String()
	c.SerialNumber = strings.ToUpper(x.SerialNumber.Text(16))
	c.NotBefore = x.NotBefore.UTC()
	c.NotAfter = x.NotAfter.UTC()
	c.PublicKeyAlgorithm = x.PublicKeyAlgorithm.String()
	c.PublicKeyBits = publicKeyBits(x)
	c.SignatureAlgorithm = x.SignatureAlgorithm.String()
	c.IsCA = x.IsCA
	c.SelfSigned = x.CheckSignatureFrom(x) == nil && bytes.Equal(x.RawSubject, x.RawIssuer)
	return c
}

// Expired indique un certificat expiré à la date donnée.
func (c Certificate) Expired(at time.Time) bool {
	return !c.NotAfter.IsZero() && at.After(c.NotAfter)
}

// publicKeyBits renvoie la taille de la clé publique (0 si l'algorithme est inconnu).
func publicKeyBits(x *x509.Certificate) int {
	switch k := x.PublicKey.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	}
	return 0
}
