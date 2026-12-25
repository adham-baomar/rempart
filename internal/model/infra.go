// internal/model/infra.go
//
// Données d'infrastructure ajoutées en v2.3 : sous-réseaux et adresses des DC,
// date de dernière sauvegarde de la partition, politique de réplication des
// mots de passe des RODC et zones DNS intégrées à l'AD. Chaque partie a sa
// source : un snapshot qui ne la porte pas laisse la règle « non évaluée ».
package model

import "time"

// Sources ajoutées en v2.3.
const (
	SourceLDAPSites  = "ldap_sites"  // sous-réseaux lus et adresses de tous les DC résolues
	SourceLDAPBackup = "ldap_backup" // métadonnées de réplication de la partition lues
	SourceLDAPRODC   = "ldap_rodc"   // politique de réplication des RODC lue
	SourceLDAPDNS    = "ldap_dns"    // zones DNS de l'annuaire lues
)

// Infra regroupe ces données. Une tranche nil signifie « non lue » ; une
// tranche vide signifie « lue, et il n'y a rien ».
type Infra struct {
	// Subnets : sous-réseaux déclarés (CN=Subnets,CN=Sites), au format CIDR.
	Subnets []string `json:"subnets"`
	// DCAddresses : adresses de chaque DC, résolues par DNS à la collecte.
	DCAddresses []DCAddress  `json:"dc_addresses"`
	Backup      *BackupState `json:"backup,omitempty"`
	RODCs       []RODC       `json:"rodcs"`
	DNSZones    []DNSZone    `json:"dns_zones"`
}

// DCAddress : adresses d'un contrôleur de domaine.
type DCAddress struct {
	Name      string   `json:"name"` // sAMAccountName
	Host      string   `json:"host"`
	Addresses []string `json:"addresses"`
}

// BackupState : dernière écriture de dSASignature sur la racine du domaine,
// que les sauvegardes compatibles avec l'AD mettent à jour.
type BackupState struct {
	LastBackup *time.Time `json:"last_backup,omitempty"`
}

// RODC : politique de réplication des mots de passe d'un contrôleur en lecture seule.
type RODC struct {
	Name   string   `json:"name"`
	DN     string   `json:"dn"`
	Reveal []string `json:"reveal"`       // msDS-RevealOnDemandGroup (DN)
	Never  []string `json:"never_reveal"` // msDS-NeverRevealGroup (DN)
}

// Valeurs de DNSZone.AllowUpdate ([MS-DNSP] 2.2.6.1.1).
const (
	DNSUpdateUnknown = -1
	DNSUpdateNone    = 0
	DNSUpdateAll     = 1 // mises à jour non sécurisées acceptées
	DNSUpdateSecure  = 2
)

// DNSZone : zone DNS intégrée à l'Active Directory.
type DNSZone struct {
	Name        string `json:"name"`
	DN          string `json:"dn"`
	AllowUpdate int    `json:"allow_update"`
}
