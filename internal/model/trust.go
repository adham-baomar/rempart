// internal/model/trust.go
//
// Relations d'approbation du domaine (objets trustedDomain de CN=System).
// Constantes de [MS-ADTS] §6.1.6.7.9 (trustAttributes), §6.1.6.7.12
// (trustDirection) et §6.1.6.7.15 (trustType), et msDS-SupportedEncryptionTypes
// ([MS-KILE] §2.2.7).
package model

// SourceLDAPTrusts : objets trustedDomain lus.
const SourceLDAPTrusts = "ldap_trusts"

// Sens d'une approbation, vu depuis le domaine audité.
const (
	// TrustDirectionInbound : le domaine partenaire approuve le domaine audité
	// (les comptes audités accèdent au partenaire).
	TrustDirectionInbound uint32 = 0x1
	// TrustDirectionOutbound : le domaine audité approuve le partenaire (les
	// comptes du partenaire accèdent aux ressources auditées).
	TrustDirectionOutbound uint32 = 0x2
)

// Types d'approbation.
const (
	TrustTypeDownlevel uint32 = 1 // domaine Windows NT 4
	TrustTypeUplevel   uint32 = 2 // domaine Active Directory
	TrustTypeMIT       uint32 = 3 // royaume Kerberos non Windows
	TrustTypeDCE       uint32 = 4
	TrustTypeAAD       uint32 = 5 // Entra ID (Kerberos cloud)
)

// Attributs d'approbation (trustAttributes).
const (
	TrustNonTransitive                    uint32 = 0x00000001
	TrustUplevelOnly                      uint32 = 0x00000002
	TrustQuarantinedDomain                uint32 = 0x00000004 // filtrage des SID (approbation externe)
	TrustForestTransitive                 uint32 = 0x00000008 // approbation de forêt
	TrustCrossOrganization                uint32 = 0x00000010 // authentification sélective
	TrustWithinForest                     uint32 = 0x00000020 // approbation interne à la forêt
	TrustTreatAsExternal                  uint32 = 0x00000040 // historique des SID autorisé sur une approbation de forêt
	TrustUsesRC4Encryption                uint32 = 0x00000080
	TrustCrossOrganizationNoTGTDelegation uint32 = 0x00000200
	TrustPIMTrust                         uint32 = 0x00000400
	TrustCrossOrganizationEnableTGTDeleg  uint32 = 0x00000800 // délégation de TGT autorisée
	TrustDisableAuthTargetValidation      uint32 = 0x00001000
)

// Types de chiffrement Kerberos AES (msDS-SupportedEncryptionTypes).
const (
	EncTypeAES128 uint32 = 0x08
	EncTypeAES256 uint32 = 0x10
)

// Trust est un objet trustedDomain.
type Trust struct {
	Object
	// Partner : nom DNS du domaine partenaire (trustPartner).
	Partner string `json:"partner"`
	// FlatName : nom NetBIOS du partenaire.
	FlatName string `json:"flat_name,omitempty"`
	// SID : SID du domaine partenaire (securityIdentifier) ; vide pour un
	// royaume MIT.
	SID        string `json:"sid,omitempty"`
	Direction  uint32 `json:"direction"`
	Type       uint32 `json:"type"`
	Attributes uint32 `json:"attributes"`
	// EncryptionTypes : msDS-SupportedEncryptionTypes ; EncryptionTypesSet est
	// faux si l'attribut est absent (types par défaut du DC).
	EncryptionTypes    uint32 `json:"encryption_types,omitempty"`
	EncryptionTypesSet bool   `json:"encryption_types_set,omitempty"`
}

// Outbound indique que le domaine audité approuve le partenaire.
func (t Trust) Outbound() bool { return t.Direction&TrustDirectionOutbound != 0 }

// Inbound indique que le partenaire approuve le domaine audité.
func (t Trust) Inbound() bool { return t.Direction&TrustDirectionInbound != 0 }

// Has indique si tous les bits de f sont présents dans trustAttributes.
func (t Trust) Has(f uint32) bool { return t.Attributes&f == f }
