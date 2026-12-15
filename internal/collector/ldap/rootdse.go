// internal/collector/ldap/rootdse.go
//
// Lecture du RootDSE : première requête de toute collecte. Elle donne les
// partitions à parcourir (domaine, Configuration, Schéma, zones DNS), les niveaux
// fonctionnels, l'identité du DC interrogé et son heure, et permet de vérifier
// que la cible est bien un DC Active Directory accessible en écriture (un RODC ne
// détient pas les secrets et peut avoir une vue filtrée de certains attributs).
package ldap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// OID des capacités annoncées dans supportedCapabilities ([MS-ADTS] §3.1.1.3.4.3).
const (
	capActiveDirectory = "1.2.840.113556.1.4.800"  // LDAP_CAP_ACTIVE_DIRECTORY_OID
	capADLDS           = "1.2.840.113556.1.4.1851" // LDAP_CAP_ACTIVE_DIRECTORY_ADAM_OID
	capPartialSecrets  = "1.2.840.113556.1.4.1920" // LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID (RODC)
	capLDAPInteg       = "1.2.840.113556.1.4.1791" // LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID
)

// kerberosMaxSkew est la tolérance d'horloge par défaut de Kerberos dans AD.
const kerberosMaxSkew = 5 * time.Minute

var rootDSEAttributes = []string{
	"defaultNamingContext", "configurationNamingContext", "schemaNamingContext",
	"rootDomainNamingContext", "namingContexts", "dnsHostName", "serverName",
	"dsServiceName", "ldapServiceName", "domainFunctionality", "forestFunctionality",
	"domainControllerFunctionality", "supportedControl", "supportedCapabilities",
	"supportedSASLMechanisms", "isGlobalCatalogReady", "isSynchronized",
	"highestCommittedUSN", "currentTime",
}

// FunctionalLevel est un niveau fonctionnel AD (msDS-Behavior-Version).
type FunctionalLevel int

// String renvoie la version de Windows Server correspondante.
func (l FunctionalLevel) String() string {
	switch l {
	case 0:
		return "Windows 2000"
	case 1:
		return "Windows Server 2003 (intérim)"
	case 2:
		return "Windows Server 2003"
	case 3:
		return "Windows Server 2008"
	case 4:
		return "Windows Server 2008 R2"
	case 5:
		return "Windows Server 2012"
	case 6:
		return "Windows Server 2012 R2"
	case 7:
		return "Windows Server 2016"
	case 10:
		return "Windows Server 2025"
	default:
		return "inconnu (" + strconv.Itoa(int(l)) + ")"
	}
}

// RootDSE regroupe les informations utiles du RootDSE.
type RootDSE struct {
	DefaultNamingContext       string          `json:"default_naming_context"`
	ConfigurationNamingContext string          `json:"configuration_naming_context"`
	SchemaNamingContext        string          `json:"schema_naming_context"`
	RootDomainNamingContext    string          `json:"root_domain_naming_context"`
	NamingContexts             []string        `json:"naming_contexts"`
	DNSHostName                string          `json:"dns_host_name"`
	ServerName                 string          `json:"server_name"`
	DSServiceName              string          `json:"ds_service_name"`
	LDAPServiceName            string          `json:"ldap_service_name"`
	DomainFunctionality        FunctionalLevel `json:"domain_functionality"`
	ForestFunctionality        FunctionalLevel `json:"forest_functionality"`
	DCFunctionality            FunctionalLevel `json:"dc_functionality"`
	SupportedControls          []string        `json:"supported_controls"`
	SupportedCapabilities      []string        `json:"supported_capabilities"`
	SupportedSASLMechanisms    []string        `json:"supported_sasl_mechanisms"`
	IsGlobalCatalogReady       bool            `json:"is_global_catalog_ready"`
	IsSynchronized             bool            `json:"is_synchronized"`
	HighestCommittedUSN        int64           `json:"highest_committed_usn"`
	CurrentTime                time.Time       `json:"current_time"`
	// ClockSkew = heure du DC - heure locale (au milieu de la requête).
	ClockSkew time.Duration `json:"clock_skew_ns"`
}

// ReadRootDSE lit le RootDSE. La requête est autorisée sans authentification,
// ce qui permet de l'appeler avant Bind (par exemple pour connaître le FQDN du DC).
func (c *Conn) ReadRootDSE(ctx context.Context) (*RootDSE, error) {
	req := goldap.NewSearchRequest("", goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		0, 0, false, "(objectClass=*)", rootDSEAttributes, nil)

	before := time.Now()
	res, err := c.Search(ctx, req)
	after := time.Now()
	if err != nil {
		return nil, fmt.Errorf("lecture du RootDSE : %w", err)
	}
	if len(res.Entries) != 1 {
		return nil, fmt.Errorf("lecture du RootDSE : %d entrée(s) au lieu d'une", len(res.Entries))
	}
	local := before.Add(after.Sub(before) / 2)
	return parseRootDSE(res.Entries[0], local)
}

func parseRootDSE(e *goldap.Entry, localTime time.Time) (*RootDSE, error) {
	get := e.GetEqualFoldAttributeValue
	all := e.GetEqualFoldAttributeValues

	r := &RootDSE{
		DefaultNamingContext:       get("defaultNamingContext"),
		ConfigurationNamingContext: get("configurationNamingContext"),
		SchemaNamingContext:        get("schemaNamingContext"),
		RootDomainNamingContext:    get("rootDomainNamingContext"),
		NamingContexts:             all("namingContexts"),
		DNSHostName:                strings.ToLower(get("dnsHostName")),
		ServerName:                 get("serverName"),
		DSServiceName:              get("dsServiceName"),
		LDAPServiceName:            get("ldapServiceName"),
		SupportedControls:          all("supportedControl"),
		SupportedCapabilities:      all("supportedCapabilities"),
		SupportedSASLMechanisms:    all("supportedSASLMechanisms"),
		IsGlobalCatalogReady:       strings.EqualFold(get("isGlobalCatalogReady"), "TRUE"),
		IsSynchronized:             strings.EqualFold(get("isSynchronized"), "TRUE"),
	}

	var err error
	if r.DomainFunctionality, err = parseLevel(get("domainFunctionality")); err != nil {
		return nil, fmt.Errorf("domainFunctionality : %w", err)
	}
	if r.ForestFunctionality, err = parseLevel(get("forestFunctionality")); err != nil {
		return nil, fmt.Errorf("forestFunctionality : %w", err)
	}
	if r.DCFunctionality, err = parseLevel(get("domainControllerFunctionality")); err != nil {
		return nil, fmt.Errorf("domainControllerFunctionality : %w", err)
	}
	if v := get("highestCommittedUSN"); v != "" {
		if r.HighestCommittedUSN, err = strconv.ParseInt(v, 10, 64); err != nil {
			return nil, fmt.Errorf("highestCommittedUSN %q : %w", v, err)
		}
	}
	if v := get("currentTime"); v != "" {
		t, err := ParseGeneralizedTime(v)
		if err != nil {
			return nil, fmt.Errorf("currentTime : %w", err)
		}
		r.CurrentTime = t
		// currentTime n'a qu'une précision à la seconde : on arrondit l'écart.
		r.ClockSkew = t.Sub(localTime).Round(time.Second)
	}
	return r, nil
}

func parseLevel(v string) (FunctionalLevel, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("niveau fonctionnel invalide %q", v)
	}
	return FunctionalLevel(n), nil
}

// ParseGeneralizedTime décode le format GeneralizedTime d'AD
// (« 20261210153000.0Z », éventuellement sans fraction ou avec décalage).
func ParseGeneralizedTime(v string) (time.Time, error) {
	for _, layout := range []string{"20060102150405.0Z", "20060102150405Z", "20060102150405.0Z0700", "20060102150405Z0700"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("date GeneralizedTime invalide %q", v)
}

func (r *RootDSE) has(list []string, oid string) bool {
	for _, v := range list {
		if v == oid {
			return true
		}
	}
	return false
}

// IsActiveDirectory : la cible est un DC AD DS (et non AD LDS ou un autre annuaire).
func (r *RootDSE) IsActiveDirectory() bool {
	return r.has(r.SupportedCapabilities, capActiveDirectory) && !r.has(r.SupportedCapabilities, capADLDS)
}

// IsReadOnlyDC : la cible est un RODC.
func (r *RootDSE) IsReadOnlyDC() bool { return r.has(r.SupportedCapabilities, capPartialSecrets) }

// SupportsSigning : le DC sait signer/sceller le trafic LDAP (Windows 2003+).
func (r *RootDSE) SupportsSigning() bool { return r.has(r.SupportedCapabilities, capLDAPInteg) }

// SupportsControl indique si le DC annonce le contrôle LDAP oid.
func (r *RootDSE) SupportsControl(oid string) bool { return r.has(r.SupportedControls, oid) }

// DomainDNSName déduit « corp.example.com » de « DC=corp,DC=example,DC=com ».
func (r *RootDSE) DomainDNSName() string { return DNToDNSName(r.DefaultNamingContext) }

// ForestDNSName renvoie le nom DNS du domaine racine de la forêt.
func (r *RootDSE) ForestDNSName() string { return DNToDNSName(r.RootDomainNamingContext) }

// ApplicationPartitions renvoie les partitions autres que domaine, Configuration
// et Schéma (DomainDnsZones, ForestDnsZones, partitions applicatives).
func (r *RootDSE) ApplicationPartitions() []string {
	var out []string
	for _, nc := range r.NamingContexts {
		if !strings.EqualFold(nc, r.DefaultNamingContext) &&
			!strings.EqualFold(nc, r.ConfigurationNamingContext) &&
			!strings.EqualFold(nc, r.SchemaNamingContext) {
			out = append(out, nc)
		}
	}
	return out
}

// Check vérifie que la cible convient à un audit. Une erreur est bloquante ;
// les avertissements sont à journaliser et à recopier dans le rapport.
func (r *RootDSE) Check() (warnings []string, err error) {
	if !r.IsActiveDirectory() {
		return nil, errors.New("la cible n'est pas un contrôleur de domaine Active Directory (capacité 1.2.840.113556.1.4.800 absente, ou instance AD LDS)")
	}
	if r.DefaultNamingContext == "" || r.ConfigurationNamingContext == "" || r.SchemaNamingContext == "" {
		return nil, errors.New("RootDSE incomplet : partitions domaine/Configuration/Schéma introuvables")
	}
	for _, oid := range []string{goldap.ControlTypePaging, goldap.ControlTypeMicrosoftSDFlags} {
		if !r.SupportsControl(oid) {
			return nil, fmt.Errorf("le DC n'annonce pas le contrôle LDAP %s, indispensable à la collecte", oid)
		}
	}
	if r.IsReadOnlyDC() {
		warnings = append(warnings, "le DC interrogé est un RODC : préférer un DC accessible en écriture (vue partielle de certains attributs)")
	}
	if !r.IsSynchronized {
		warnings = append(warnings, "le DC indique ne pas avoir terminé sa synchronisation initiale : les données peuvent être incomplètes")
	}
	if !r.CurrentTime.IsZero() {
		skew := r.ClockSkew
		if skew < 0 {
			skew = -skew
		}
		if skew > kerberosMaxSkew {
			warnings = append(warnings, fmt.Sprintf("horloge locale décalée de %s par rapport au DC : l'authentification Kerberos échouera (tolérance %s)", skew, kerberosMaxSkew))
		}
	}
	return warnings, nil
}

// DNToDNSName convertit les composants DC= d'un DN en nom DNS.
func DNToDNSName(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var labels []string
	for _, rdn := range parsed.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "DC") {
				labels = append(labels, strings.ToLower(a.Value))
			}
		}
	}
	return strings.Join(labels, ".")
}
