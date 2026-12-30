// internal/enrich/enrich.go
//
// Point d'entrée de l'enrichissement : à partir d'un snapshot brut, il produit
// les collections normalisées qu'évaluent les règles YAML. Il ne fait aucun
// accès réseau : l'analyse peut tourner hors ligne, sur un autre poste que la
// collecte.
package enrich

import (
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Result regroupe les données enrichies d'un snapshot.
type Result struct {
	Directory *Directory
	Schema    *model.SchemaIndex
	// Templates et Authorities sont vides si AD CS est absent ou non collecté
	// (voir Snapshot.Meta.Sources pour distinguer les deux cas).
	Domains     []Domain
	Users       []User
	Computers   []Computer
	Accounts    []Account // Users et Computers sous leur forme commune
	Groups      []Group
	Templates   []Template
	Authorities []Authority
	// CRLs et NTAuthCertificates : CRL de l'annuaire et certificats de
	// NTAuthCertificates (vides si AD CS est absent).
	CRLs               []CRL
	NTAuthCertificates []NTAuthCertificate
	// PKIEndpoints : points HTTP de CDP, AIA et OCSP sondés.
	PKIEndpoints []PKIEndpoint
	Trusts       []Trust
	// PasswordPolicies : PSO enrichies (vide si aucune ou non collectées).
	PasswordPolicies []PasswordPolicy
	// ControlEdges et ControlPaths : contrôle des objets via leurs ACL (vides
	// si les descripteurs de sécurité n'ont pas été collectés).
	ControlEdges []ControlEdge
	ControlPaths []ControlPath
	// HopEdges : arêtes de délégation Kerberos et AD CS (hops.go) ;
	// AttackPaths : chemins multi-sauts qui en utilisent au moins une.
	HopEdges    []ControlEdge
	AttackPaths []ControlPath
	// Tiering : UO de tiering retenues ; Tier1Paths : chemins vers le Tier 1 ;
	// MemberServers : serveurs membres avec leur tier (voir tier1.go).
	Tiering       *Tiering
	Tier1Paths    []ControlPath
	MemberServers []MemberServer
	// GPPPasswords : mots de passe des préférences de GPO lus dans SYSVOL.
	GPPPasswords []GPPPassword
	// ScriptSecrets : identifiants en clair dans les scripts (GPO, NETLOGON).
	ScriptSecrets []ScriptSecret
	// GPOUserRights : droits d'utilisateur sensibles accordés par les GPO.
	GPOUserRights []GPOUserRight
	// GPOLocalGroups : groupes locaux (Administrateurs, Bureau à distance…)
	// remplis par les GPO (groupes restreints et préférences).
	GPOLocalGroups []GPOLocalGroup
	// DCHardening : signature LDAP et SMB, liaison de canal, NTLMv1 et
	// Spouleur, par contrôleur de domaine.
	DCHardening []DCHardening
	// DCEventLogs : journaux et traçabilité des DC (eventlogs.go).
	DCEventLogs []DCEventLog
	// SACLChecks : audit des accès sur les objets sensibles (sacl.go).
	SACLChecks []SACLCheck
	// HybridAssets : comptes liés à Entra ID (hybrid.go).
	HybridAssets []HybridAsset
	// AuditPolicy : audit avancé des DC et des serveurs d'autorité (v1.8).
	AuditPolicy []AuditPolicy
	// HostHardening : NTLM (et, plus tard, protection de LSA) sur chaque
	// ordinateur Windows actif, d'après les GPO (et le registre des DC).
	HostHardening []HostHardening
	// WebEnrollment : points d'inscription web AD CS sondés (ESC8).
	WebEnrollment []WebEnrollment
	// ManagedServiceAccounts : gMSA et dMSA avec les lecteurs de leur mot de
	// passe (msDS-GroupMSAMembership, voir msa.go).
	ManagedServiceAccounts []ManagedServiceAccount
	// LAPSReaders : ordinateurs gérés par LAPS avec les lecteurs de leur mot
	// de passe (voir laps.go).
	LAPSReaders []LAPSComputer
	// Tier2Paths : chemins des principaux sans tier vers le Tier 2 (tier2.go).
	Tier2Paths []ControlPath
	// Delegations : délégations explicites sur le domaine, les UO et les
	// conteneurs (delegations.go).
	Delegations []Delegation
	// ExternalTier0Members, ForestTier0Members, ForestAdminGroups : membres
	// des groupes Tier 0 venus d'autres forêts ou domaines, et groupes
	// d'administration de la forêt (forest.go).
	ExternalTier0Members []ForeignMember
	ForestTier0Members   []ForeignMember
	ForestAdminGroups    []ForestAdminGroup
	// DirectorySettings : réglages de forêt (dSHeuristics) ; KDSRootKeys :
	// accès aux clés racine KDS (directorysettings.go).
	DirectorySettings []DirectorySettings
	KDSRootKeys       []KDSRootKey
	// DCSubnets, ADBackups, RODCPolicies et DNSZones : infra.go (v2.3).
	DCSubnets    []DCSubnet
	ADBackups    []ADBackup
	RODCPolicies []RODCPolicy
	DNSZones     []DNSZone
	// DMSACreators : dmsa.go (v2.4).
	DMSACreators []DMSACreator
	// Unavailable : collections qui ne peuvent pas être évaluées sur ce
	// snapshot, avec la raison (les règles qui les lisent sont non évaluées).
	Unavailable map[string]string
	// Examined remplace, pour une collection, le nombre d'objets examinés
	// affiché (control_paths : objets dont la DACL a été analysée).
	Examined map[string]int
	// Warnings signale les données illisibles ignorées (descripteur corrompu…).
	Warnings []string
}

// Build enrichit un snapshot avec les options par défaut. now sert aux
// calculs d'expiration (date de la collecte en général, pour qu'un rapport
// rejoué plus tard reste identique).
func Build(snap *model.Snapshot, now time.Time) *Result {
	return BuildWith(snap, now, Options{})
}

// BuildWith enrichit un snapshot avec des options (UO de tiering imposées).
func BuildWith(snap *model.Snapshot, now time.Time, opt Options) *Result {
	r := &Result{
		Directory:   newDirectory(snap, newForestView(snap, opt.Forest)),
		Schema:      snap.Schema.Index(),
		Unavailable: map[string]string{},
	}
	r.Domains = enrichDomain(snap)
	r.Users, r.Computers, r.Groups = enrichAccounts(snap, r.Directory, now)
	applyAuthN(snap, r.Users, r.Domains)
	emergencyWarnings := applyEmergency(snap, r.Users, opt.EmergencyAccounts, opt.Forest != nil)
	r.PasswordPolicies = enrichPSO(snap, r.Directory, r.Users, r.Computers)
	r.Tiering = detectTiering(snap, opt)
	r.MemberServers = r.Tiering.applyTiers(snap, r.Users, r.Computers, r.Groups)
	r.Accounts = Accounts(r.Users, r.Computers)
	r.ManagedServiceAccounts = enrichMSAs(snap, r.Directory, r.Users, r.Computers, r.Groups)
	r.LAPSReaders = enrichLAPSReaders(snap, r.Directory, r.Schema, r.Users, r.Computers, r.Groups)
	if why := lapsUnavailable(snap); why != "" {
		r.Unavailable["laps_readers"] = why
	}
	if !snap.Meta.HasSource(model.SourceLDAPMSA) {
		r.Unavailable["managed_service_accounts"] = "msDS-GroupMSAMembership non collecté (snapshot antérieur à la v1.6 ou collecte des comptes en échec)"
	}
	r.GPOUserRights = enrichGPOUserRights(snap, r.Directory, r.Computers)
	r.GPOLocalGroups = enrichGPOLocalGroups(snap, r.Directory, r.Tiering, r.Computers)
	r.DCHardening = enrichDCHardening(snap, r.Computers, opt.PatchTable)
	if why := dcHardeningUnavailable(snap); why != "" {
		r.Unavailable["dc_hardening"] = why
	}
	r.DCEventLogs = enrichDCEventLogs(snap, r.Computers)
	if why := dcEventLogsUnavailable(snap); why != "" {
		r.Unavailable["dc_event_logs"] = why
	}
	r.SACLChecks = enrichSACL(snap, r.Directory)
	if why := saclUnavailable(snap); why != "" {
		r.Unavailable["sacl_audit"] = why
	}
	r.AuditPolicy = enrichAudit(snap, r.Computers)
	if why := auditUnavailable(snap); why != "" {
		r.Unavailable["audit_policy"] = why
	}
	r.WebEnrollment = enrichWebEnrollment(snap.ADCS)
	if why := webEnrollmentUnavailable(snap); why != "" {
		r.Unavailable["web_enrollment"] = why
	}
	r.HostHardening = enrichHostHardening(snap, r.Computers)
	if why := hostHardeningUnavailable(snap); why != "" {
		r.Unavailable["host_hardening"] = why
	}
	r.GPPPasswords = enrichGPPPasswords(snap, r.Accounts, now)
	var scripts int
	r.ScriptSecrets, scripts = enrichScriptSecrets(snap, r.Accounts)
	r.Trusts = enrichTrusts(snap.Trusts, now)
	r.Templates, r.Authorities, r.Warnings = enrichADCS(snap.ADCS, r.Directory, now)
	r.CRLs, r.NTAuthCertificates = enrichCRLs(snap.ADCS, now), enrichNTAuth(snap.ADCS, now)
	if why := crlsUnavailable(snap); why != "" {
		r.Unavailable["crls"] = why
	}
	r.PKIEndpoints = enrichPKIEndpoints(snap.ADCS, r.CRLs, now)
	if why := pkiEndpointsUnavailable(snap); why != "" {
		r.Unavailable["pki_endpoints"] = why
	}
	var warns []string
	var examined int
	r.ControlEdges, examined, warns = r.Directory.ControlEdges(snap, r.Schema)
	r.Examined = map[string]int{"control_paths": examined, "script_secrets": scripts, "gpp_passwords": gposRead(snap),
		"gpo_user_rights": securityTemplatesRead(snap), "gpo_local_groups": groupSettingsRead(snap)}
	r.Warnings = append(r.Warnings, warns...)
	r.Examined["managed_service_accounts"] = len(r.ManagedServiceAccounts)
	r.Examined["laps_readers"] = len(r.LAPSReaders)
	r.Warnings = append(r.Warnings, r.Tiering.Warnings...)
	r.Warnings = append(r.Warnings, emergencyWarnings...)
	r.ControlPaths = r.Directory.ControlPaths(r.ControlEdges)
	r.HybridAssets = enrichHybrid(snap, r)
	if r.ControlPaths == nil {
		r.ControlPaths = []ControlPath{}
	}
	r.HopEdges = r.Directory.HopEdges(snap, r.Templates, r.Authorities, r.DCHardening, r.GPOLocalGroups)
	r.AttackPaths = r.Directory.AttackPaths(r.ControlEdges, r.HopEdges)
	r.Examined["attack_paths"] = examined
	tier0Hosts := map[string]bool{}
	for _, c := range r.Computers {
		if c.Tier == Tier0 {
			tier0Hosts[c.SID] = true
		}
	}
	r.Tier1Paths = r.Directory.Tier1Paths(r.ControlEdges, r.Tiering, snap, tier0Hosts)
	r.Examined["tier1_paths"] = examined
	r.Tier2Paths = r.Directory.Tier2Paths(r.ControlEdges, r.Tiering, snap, tier0Hosts)
	r.Examined["tier2_paths"] = examined
	if why := r.Tiering.Tier2Reason(); why != "" {
		r.Unavailable["tier2_paths"] = why
	}
	r.Delegations = enrichDelegations(snap, r.Directory, r.Schema, r.Tiering, r.Users, r.Computers, r.Groups)
	r.Examined["delegations"] = delegationTargets(snap)
	if snap.Containers == nil {
		r.Unavailable["delegations"] = "UO et conteneurs non collectés (snapshot sans la source ldap_containers)"
	}
	r.DMSACreators = enrichDMSACreators(snap, r.Directory, r.Tiering, r.Users, r.Computers, r.Groups)
	r.Examined["dmsa_creators"] = delegationTargets(snap)
	if snap.Containers == nil {
		r.Unavailable["dmsa_creators"] = "UO et conteneurs non collectés (snapshot sans la source ldap_containers)"
	}
	r.ExternalTier0Members, r.ForestTier0Members = enrichForeignMembers(snap, r.Directory)
	if why := forestMembersUnavailable(r.Directory.forest); why != "" {
		r.Unavailable["forest_tier0_members"] = why
	}
	r.ForestAdminGroups = enrichForestAdminGroups(snap, r.Directory)
	r.DirectorySettings = enrichDirectorySettings(snap)
	r.DCSubnets = enrichDCSubnets(snap)
	r.ADBackups = enrichADBackup(snap, now)
	r.RODCPolicies = enrichRODCs(snap, r.Directory)
	r.DNSZones = enrichDNSZones(snap)
	var kdsWarns []string
	r.KDSRootKeys, kdsWarns = enrichKDSRootKeys(snap, r.Directory)
	r.Warnings = append(r.Warnings, kdsWarns...)
	tier0Groups := r.Directory.privilegedGroupCount(snap)
	r.Examined["external_tier0_members"] = tier0Groups
	r.Examined["forest_tier0_members"] = tier0Groups
	if !r.Tiering.Tier1Available() {
		r.Unavailable["tier1_paths"] = r.Tiering.Tier1Reason
		r.Unavailable["member_servers"] = r.Tiering.Tier1Reason
	}
	return r
}
