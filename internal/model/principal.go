// internal/model/principal.go
//
// Objets de sécurité du domaine : utilisateurs, groupes, ordinateurs.
//
// Le modèle reste proche des attributs LDAP (pas d'interprétation) : les
// valeurs dérivées « de sécurité » (appartenance transitive, compte privilégié,
// Tier 0, droits effectifs) sont calculées par internal/enrich et ne figurent
// pas ici, pour que le snapshot brut reste rejouable avec de nouvelles règles.
//
// La clé stable d'un objet est son objectGUID (inchangé par un renommage ou un
// déplacement) : c'est elle qu'utilise le mode diff.
package model

import (
	"time"

	"github.com/adham-baomar/rempart/internal/winsec"
)

// Object regroupe les attributs communs à tout objet collecté.
type Object struct {
	DN          string      `json:"dn"`
	GUID        winsec.GUID `json:"object_guid"`
	Name        string      `json:"name"` // cn / name
	ObjectClass []string    `json:"object_class,omitempty"`
	WhenCreated *time.Time  `json:"when_created,omitempty"`
	WhenChanged *time.Time  `json:"when_changed,omitempty"`
	// SecurityDescriptor : nTSecurityDescriptor brut (OWNER|GROUP|DACL), encodé
	// en base64 dans le JSON. Décodé en Phase 3 par internal/winsec.
	SecurityDescriptor []byte `json:"security_descriptor,omitempty"`
}

// Key renvoie la clé stable de l'objet (objectGUID, à défaut le DN).
func (o Object) Key() string {
	if !o.GUID.IsZero() {
		return o.GUID.String()
	}
	return o.DN
}

// Principal est un objet porteur d'un SID (utilisateur, groupe, ordinateur).
type Principal struct {
	Object
	SID            winsec.SID   `json:"sid"`
	SAMAccountName string       `json:"sam_account_name"`
	Description    string       `json:"description,omitempty"`
	AdminCount     bool         `json:"admin_count,omitempty"`
	MemberOf       []string     `json:"member_of,omitempty"` // DN des groupes, appartenance directe
	SIDHistory     []winsec.SID `json:"sid_history,omitempty"`
}

// RID renvoie l'identifiant relatif du principal.
func (p Principal) RID() uint32 { return p.SID.RID() }

// Account regroupe les attributs d'authentification partagés par les comptes
// utilisateur et ordinateur.
type Account struct {
	UserAccountControl uint32   `json:"user_account_control"`
	UACFlags           []string `json:"uac_flags,omitempty"` // noms lisibles, pour le rapport
	Enabled            bool     `json:"enabled"`

	ServicePrincipalNames []string `json:"service_principal_names,omitempty"`
	PrimaryGroupID        uint32   `json:"primary_group_id"`

	PwdLastSet         *time.Time `json:"pwd_last_set,omitempty"`
	LastLogonTimestamp *time.Time `json:"last_logon_timestamp,omitempty"` // répliqué, précision ~14 jours
	AccountExpires     *time.Time `json:"account_expires,omitempty"`

	// SupportedEncryptionTypes : msDS-SupportedEncryptionTypes (nil = attribut absent).
	SupportedEncryptionTypes *uint32 `json:"supported_encryption_types,omitempty"`

	// Délégation Kerberos.
	AllowedToDelegateTo []string `json:"allowed_to_delegate_to,omitempty"` // délégation contrainte
	// AllowedToActOnBehalf : msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD), descripteur brut.
	AllowedToActOnBehalf []byte `json:"allowed_to_act_on_behalf,omitempty"`

	// KeyCredentialLinks : nombre de valeurs de msDS-KeyCredentialLink (Windows Hello,
	// ou « shadow credentials » si inattendu). Les clés elles-mêmes ne sont pas conservées.
	KeyCredentialLinks int `json:"key_credential_links,omitempty"`

	// AssignedAuthNPolicySilo et AssignedAuthNPolicy : DN du silo et de la
	// stratégie d'authentification assignés au compte (v1.8, source ldap_authn).
	AssignedAuthNPolicySilo string `json:"assigned_authn_policy_silo,omitempty"`
	AssignedAuthNPolicy     string `json:"assigned_authn_policy,omitempty"`

	// KeyVersionNumber : msDS-KeyVersionNumber (v1.8). Pour krbtgt, il vaut 2 à
	// la création du domaine et augmente de 1 à chaque changement de mot de
	// passe : il sert à estimer le nombre de rotations. Nil si illisible.
	KeyVersionNumber *uint32 `json:"key_version_number,omitempty"`

	// AltSecurityIdentities : mappages explicites de certificats ou de comptes
	// (v2.2, source ldap_certmap).
	AltSecurityIdentities []string `json:"alt_security_identities,omitempty"`
}

// HasUAC indique si un bit de userAccountControl est positionné.
func (a Account) HasUAC(bit uint32) bool { return a.UserAccountControl&bit != 0 }

// PasswordAgeDays renvoie l'âge du mot de passe en jours à la date at (-1 si inconnu).
func (a Account) PasswordAgeDays(at time.Time) int {
	if a.PwdLastSet == nil {
		return -1
	}
	return int(at.Sub(*a.PwdLastSet).Hours() / 24)
}

// User est un compte utilisateur (y compris comptes de service gérés).
type User struct {
	Principal
	Account
	UserPrincipalName string `json:"user_principal_name,omitempty"`
	DisplayName       string `json:"display_name,omitempty"`
	// ManagedServiceAccount : gMSA, sMSA ou dMSA (mot de passe géré par AD).
	ManagedServiceAccount string `json:"managed_service_account,omitempty"` // "", "gmsa", "smsa", "dmsa"
	// GroupMSAMembership : msDS-GroupMSAMembership brut (descripteur de
	// sécurité) d'un gMSA ou d'un dMSA : sa DACL désigne les principaux
	// autorisés à récupérer le mot de passe géré (msDS-ManagedPassword). Le
	// mot de passe lui-même n'est jamais lu. Source ldap_msa.
	GroupMSAMembership []byte `json:"group_msa_membership,omitempty"`
	// PrecededByDN : msDS-ManagedAccountPrecededByLink d'un dMSA, le compte
	// auquel il est déclaré succéder. Source ldap_dmsa.
	PrecededByDN string `json:"preceded_by_dn,omitempty"`
	// PasswordMetadata : métadonnées de réplication du mot de passe, lues
	// pour les seuls comptes privilégiés. Source ldap_pwdmeta.
	PasswordMetadata *PasswordMetadata `json:"password_metadata,omitempty"`
}

// PasswordMetadata : date de la dernière écriture d'origine de pwdLastSet et
// de unicodePwd (le mot de passe lui-même n'est jamais lu).
type PasswordMetadata struct {
	PwdLastSetChanged *time.Time `json:"pwd_last_set_changed,omitempty"`
	UnicodePwdChanged *time.Time `json:"unicode_pwd_changed,omitempty"`
}

// Group est un groupe de sécurité ou de distribution.
type Group struct {
	Principal
	GroupType uint32 `json:"group_type"`
	Scope     string `json:"scope"`    // global, domain_local, universal, builtin_local
	Security  bool   `json:"security"` // groupe de sécurité (sinon distribution)
	// Members : DN des membres directs. Les groupes de plus de 1500 membres sont
	// lus par plages (member;range=…) par le collecteur : la liste est complète.
	// Les membres dont c'est le groupe principal (primaryGroupID) n'y figurent pas.
	Members []string `json:"members,omitempty"`
}

// Computer est un compte ordinateur (poste, serveur, contrôleur de domaine).
type Computer struct {
	Principal
	Account
	DNSHostName            string `json:"dns_host_name,omitempty"`
	OperatingSystem        string `json:"operating_system,omitempty"`
	OperatingSystemVersion string `json:"operating_system_version,omitempty"`
	// LAPS : date d'expiration du mot de passe administrateur local géré, si
	// LAPS (historique ms-Mcs-AdmPwdExpirationTime ou Windows LAPS
	// msLAPS-PasswordExpirationTime) est en place. Le mot de passe n'est jamais lu.
	LAPSExpiration *time.Time `json:"laps_expiration,omitempty"`
	LAPSKind       string     `json:"laps_kind,omitempty"` // "", "legacy", "windows"
}

// IsDomainController : compte de DC (SERVER_TRUST_ACCOUNT).
func (c Computer) IsDomainController() bool { return c.HasUAC(UACServerTrustAccount) }

// IsReadOnlyDC : compte de RODC (PARTIAL_SECRETS_ACCOUNT).
func (c Computer) IsReadOnlyDC() bool { return c.HasUAC(UACPartialSecretsAccount) }
