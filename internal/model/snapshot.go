// internal/model/snapshot.go
//
// Snapshot : résultat brut et versionné d'une collecte. C'est le contrat entre
// le collecteur (qui l'écrit) et l'analyse (qui le lit, éventuellement plus tard
// et sur un autre poste). Toute évolution incompatible du format incrémente
// SchemaVersion ; ReadSnapshot refuse une version qu'il ne connaît pas.
package model

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/adham-baomar/rempart/internal/winsec"
)

// SchemaVersion est la version du format de snapshot produite par ce binaire.
const SchemaVersion = 1

// Sources de collecte : elles correspondent à target.requires des règles YAML.
// Une règle dont une source manque est « non évaluée » et sort du score.
const (
	SourceLDAP        = "ldap"
	SourceLDAPSD      = "ldap_sd"     // descripteurs de sécurité lus
	SourceLDAPSchema  = "ldap_schema" // schéma et droits étendus lus
	SourceLDAPADCS    = "ldap_adcs"   // configuration AD CS lue (même si AD CS est absent)
	SourceLDAPCDP     = "ldap_cdp"    // CRL publiées dans l'annuaire (CN=CDP) lues
	SourceHTTPPKI     = "http_pki"    // points HTTP de CDP, AIA et OCSP sondés
	SourceSMBSysvol   = "smb_sysvol"
	SourceRPCCA       = "rpc_ca"
	SourceRPCRegistry = "rpc_registry"
	SourceHTTPCA      = "http_ca"
	// SourceLDAPMSA : msDS-GroupMSAMembership demandé avec les comptes (lecteurs
	// des mots de passe de gMSA et dMSA). Absente des snapshots antérieurs à la
	// v1.6 : les règles qui en dépendent y sont non évaluées.
	SourceLDAPMSA = "ldap_msa"
	// SourceLDAPDMSA : lien de succession des dMSA lu (v2.4).
	SourceLDAPDMSA = "ldap_dmsa"
	// SourceLDAPPwdMeta : métadonnées des mots de passe privilégiés (v2.4).
	SourceLDAPPwdMeta = "ldap_pwdmeta"
)

// Snapshot regroupe tout ce qui a été collecté sur un domaine.
type Snapshot struct {
	SchemaVersion int        `json:"schema_version"`
	Meta          Meta       `json:"meta"`
	Domain        Domain     `json:"domain"`
	Users         []User     `json:"users"`
	Groups        []Group    `json:"groups"`
	Computers     []Computer `json:"computers"`
	Schema        *Schema    `json:"schema,omitempty"`
	ADCS          *ADCS      `json:"adcs,omitempty"`
	// Containers : UO, conteneurs, GPO et AdminSDHolder (source ldap_containers).
	Containers *Containers `json:"containers,omitempty"`
	// Trusts : relations d'approbation (source ldap_trusts). nil si non
	// collectées, vide si le domaine n'en a aucune.
	Trusts []Trust `json:"trusts,omitempty"`
	// PasswordSettings : stratégies de mot de passe affinées (PSO). Nil si la
	// collecte n'a pas eu lieu, vide si le domaine n'en a aucune.
	PasswordSettings []PasswordSettings `json:"password_settings,omitempty"`
	// Netlogon : scripts du partage NETLOGON (source smb_gpo_content). Nil
	// s'il n'a pas été lu.
	Netlogon *ScriptShare `json:"netlogon,omitempty"`
	// DCRegistry : durcissement lu dans le registre de chaque contrôleur de
	// domaine (source rpc_dc_registry). Nil s'il n'a pas été lu.
	DCRegistry []DCRegistry `json:"dc_registry,omitempty"`
	// SACL : SACL des objets sensibles (collect --collect-sacl, v2.0-beta.4) ;
	// nil si non demandée ou illisible.
	SACL *SACLAudit `json:"sacl,omitempty"`
	// RPCProbes : interfaces RPC de coercition testées sur chaque DC
	// (source rpc_coercion, v1.8).
	RPCProbes []RPCProbe `json:"rpc_probes,omitempty"`
	// Forest : domaines de la forêt et contrôleurs de domaine déclarés dans la
	// partition de configuration (source ldap_forest). Nil s'ils n'ont pas été
	// lus (snapshots antérieurs à la v1.7 compris).
	Forest *Forest `json:"forest,omitempty"`
	// AuthN : stratégies et silos d'authentification (source ldap_authn). Nil
	// s'ils n'ont pas été lus (snapshots antérieurs à la v1.8 compris).
	AuthN *AuthNConfig `json:"authn,omitempty"`
	// Infra : sous-réseaux, sauvegarde, RODC et zones DNS (v2.3).
	Infra *Infra `json:"infra,omitempty"`
}

// Meta décrit la collecte elle-même (preuves et contexte du rapport).
type Meta struct {
	ToolVersion string        `json:"tool_version"`
	StartedAt   time.Time     `json:"started_at"`
	Duration    time.Duration `json:"duration_ns"`
	Connection  Connection    `json:"connection"`
	Sources     []string      `json:"sources"` // sources effectivement collectées
	// Probes : sondes actives émises (web, pki, rpc). Liste vide : aucune ;
	// nil : snapshot antérieur à la v3.2.
	Probes   []string          `json:"probes"`
	Warnings []string          `json:"warnings,omitempty"`
	Errors   []CollectionError `json:"errors,omitempty"`
	Stats    map[string]int    `json:"stats,omitempty"` // objets par collection
}

// Connection résume la connexion au DC (sans aucun secret).
type Connection struct {
	DC             string        `json:"dc"`        // FQDN du DC interrogé (RootDSE)
	Address        string        `json:"address"`   // adresse:port effectifs
	Transport      string        `json:"transport"` // ldaps, starttls, ldap
	TLSVersion     string        `json:"tls_version,omitempty"`
	TLSVerified    bool          `json:"tls_verified"`
	CertSHA256     string        `json:"cert_sha256,omitempty"`
	CertNotAfter   time.Time     `json:"cert_not_after,omitempty"`
	AuthMethod     string        `json:"auth_method"`
	Identity       string        `json:"identity"` // réponse de Who am I?
	ChannelBinding bool          `json:"channel_binding"`
	ClockSkew      time.Duration `json:"clock_skew_ns"`
}

// CollectionError trace une collecte partielle (une collection en échec
// n'interrompt pas les autres ; le rapport l'affiche).
type CollectionError struct {
	Collection string `json:"collection"`
	Message    string `json:"message"`
}

// HasSource indique si une source a été collectée.
func (m Meta) HasSource(source string) bool {
	for _, s := range m.Sources {
		if s == source {
			return true
		}
	}
	return false
}

// Domain décrit le domaine audité et sa politique de mots de passe par défaut.
type Domain struct {
	Object
	DNSName       string     `json:"dns_name"`
	NetBIOSName   string     `json:"netbios_name,omitempty"`
	SID           winsec.SID `json:"sid"`
	ForestDNSName string     `json:"forest_dns_name"`

	DomainFunctionalLevel int    `json:"domain_functional_level"`
	ForestFunctionalLevel int    `json:"forest_functional_level"`
	FunctionalLevelLabel  string `json:"functional_level_label"`

	// MachineAccountQuota : ms-DS-MachineAccountQuota (comptes ordinateurs créables
	// par un utilisateur quelconque ; 10 par défaut).
	MachineAccountQuota int `json:"machine_account_quota"`

	PasswordPolicy PasswordPolicy `json:"password_policy"`
}

// PasswordPolicy est la politique par défaut portée par l'objet domaine
// (les PSO sont dans Snapshot.PasswordSettings).
type PasswordPolicy struct {
	MinLength          int           `json:"min_length"`
	HistoryLength      int           `json:"history_length"`
	MaxAge             time.Duration `json:"max_age_ns"` // 0 = n'expire jamais
	MinAge             time.Duration `json:"min_age_ns"`
	Properties         uint32        `json:"properties"` // pwdProperties
	LockoutThreshold   int           `json:"lockout_threshold"`
	LockoutDuration    time.Duration `json:"lockout_duration_ns"`
	LockoutObservation time.Duration `json:"lockout_observation_ns"`
}

// Bits de pwdProperties.
const (
	PwdPropComplex             uint32 = 0x01
	PwdPropNoAnonChange        uint32 = 0x02
	PwdPropNoClearChange       uint32 = 0x04
	PwdPropLockoutAdmins       uint32 = 0x08
	PwdPropStoreCleartext      uint32 = 0x10 // chiffrement réversible
	PwdPropRefuseMachineChange uint32 = 0x20
)

// Complexity indique si la complexité des mots de passe est exigée.
func (p PasswordPolicy) Complexity() bool { return p.Properties&PwdPropComplex != 0 }

// ReversibleEncryption indique le stockage réversible des mots de passe.
func (p PasswordPolicy) ReversibleEncryption() bool { return p.Properties&PwdPropStoreCleartext != 0 }

// WriteJSON écrit le snapshot (indenté si indent est vrai).
func (s *Snapshot) WriteJSON(w io.Writer, indent bool) error {
	if s.SchemaVersion == 0 {
		s.SchemaVersion = SchemaVersion
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	if err := writeStream(bw, s, indent); err != nil {
		return fmt.Errorf("écriture du snapshot : %w", err)
	}
	return bw.Flush()
}

// ReadSnapshot lit un snapshot JSON et vérifie sa version.
func ReadSnapshot(r io.Reader) (*Snapshot, error) {
	dec := json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	var s Snapshot
	if err := readValue(dec, reflect.ValueOf(&s).Elem()); err != nil {
		return nil, fmt.Errorf("lecture du snapshot : %w", unexpectedEOF(err))
	}
	if err := checkSnapshotVersion(s.SchemaVersion); err != nil {
		return nil, err
	}
	return &s, nil
}

func checkSnapshotVersion(v int) error {
	switch {
	case v == 0:
		return errors.New("fichier sans schema_version : ce n'est pas un snapshot rempart")
	case v > SchemaVersion:
		return fmt.Errorf("snapshot au format %d, plus récent que ce binaire (format %d) : mettre rempart à jour", v, SchemaVersion)
	case v < SchemaVersion:
		return fmt.Errorf("snapshot au format %d, plus pris en charge (format %d) : refaire la collecte", v, SchemaVersion)
	}
	return nil
}
