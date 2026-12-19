// internal/model/sacl.go
//
// SACL (audit des accès) d'objets sensibles de l'annuaire, lues sur demande
// (collect --collect-sacl, source ldap_sacl, v2.0-beta.4). La SACL exige
// SeSecurityPrivilege : Rempart ne la lit jamais par défaut (voir
// internal/collector/ldap/sdflags.go).
package model

// SourceLDAPSACL : SACL des objets sensibles, lues avec un compte qui détient
// SeSecurityPrivilege. Absente si aucune SACL n'a pu être lue.
const SourceLDAPSACL = "ldap_sacl"

// Rôles des objets dont la SACL est lue.
const (
	SACLRoleDomainRoot   = "domain_root"
	SACLRoleAdminSDHold  = "adminsdholder"
	SACLRoleDomainAdmins = "group_domain_admins"
	SACLRoleEntAdmins    = "group_enterprise_admins"
	SACLRoleSchemaAdmins = "group_schema_admins"
	SACLRoleAdmins       = "group_administrators"
	SACLRoleKrbtgt       = "user_krbtgt"
	SACLRoleCA           = "ca"
)

// SACLObject est un objet dont la SACL a été demandée.
type SACLObject struct {
	Role string `json:"role"`
	Name string `json:"name"`
	DN   string `json:"dn"`
	// SecurityDescriptor : descripteur ne contenant que la SACL (relatif à soi,
	// binaire). Vide si la SACL n'a pas pu être lue.
	SecurityDescriptor []byte `json:"security_descriptor,omitempty"`
	Readable           bool   `json:"readable"`
	Error              string `json:"error,omitempty"`
}

// SACLAudit regroupe les SACL lues.
type SACLAudit struct {
	Objects []SACLObject `json:"objects"`
}
