// internal/rules/batch_test.go
//
// Tests des règles intégrées du lot n°1 : pour chaque règle, un jeu d'objets
// contient des cas positifs (noms « hit… ») et des cas négatifs proches (noms
// « ok… »). La règle doit relever exactement les cas positifs, produire un
// message de preuve sans erreur, et être conforme si l'on retire ces cas.
package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

// acct construit un compte actif ordinaire ; les options le modifient.
func acct(name string, opts ...func(*enrich.Account)) enrich.Account {
	a := enrich.Account{
		Kind: enrich.AccountUser, SAMAccountName: name, DistinguishedName: "CN=" + name + ",DC=corp,DC=local",
		RID: 1200, Enabled: true, PrimaryGroupID: 513, PasswordAgeDays: 30, LastLogonDays: 1, CreatedDays: 400,
		ServicePrincipalNames: []string{}, PrivilegedVia: []string{}, MemberOf: []string{"Domain Users"},
		DelegatesTo: []string{}, RBCDPrincipals: []string{}, SIDHistory: []string{}, DangerousSIDHistory: []string{},
	}
	for _, o := range opts {
		o(&a)
	}
	return a
}

func priv(a *enrich.Account) {
	a.Privileged, a.PrivilegedVia, a.AdminCount = true, []string{"Domain Admins"}, true
}
func disabled(a *enrich.Account) { a.Enabled = false }
func computer(a *enrich.Account) { a.Kind, a.PrimaryGroupID = enrich.AccountComputer, 515 }
func dc(a *enrich.Account)       { computer(a); a.DomainController, a.PrimaryGroupID = true, 516; priv(a) }
func withSPN(a *enrich.Account)  { a.ServicePrincipalNames = []string{"MSSQLSvc/sql01.corp.local:1433"} }
func aesOnly(a *enrich.Account)  { a.RC4Allowed = false }
func rc4(a *enrich.Account)      { a.RC4Allowed = true }
func pwdAge(d int) func(*enrich.Account) {
	return func(a *enrich.Account) { a.PasswordAgeDays = d }
}

// pso construit une PSO lisible et robuste appliquée à un compte actif.
func pso(name string, opts ...func(*enrich.PasswordPolicy)) enrich.PasswordPolicy {
	p := enrich.PasswordPolicy{
		Name: name, DistinguishedName: "CN=" + name + ",CN=Password Settings Container,CN=System,DC=corp,DC=local",
		Readable: true, Precedence: 10, MinPasswordLength: 14, PasswordHistory: 24, Complexity: true, LockoutThreshold: 5,
		AppliesTo: []string{"GG-" + name}, Accounts: []string{"user-" + name}, PrivilegedAccounts: []string{},
	}
	for _, o := range opts {
		o(&p)
	}
	return p
}

// gpp construit un mot de passe de préférence déchiffrable pour un compte local.
func gpp(item string, opts ...func(*enrich.GPPPassword)) enrich.GPPPassword {
	g := enrich.GPPPassword{
		Name: "GPO / " + item, GPO: "GPO", File: "Machine/Preferences/Groups/Groups.xml", Part: "machine", Kind: "Groups",
		Element: "User", Item: item, UserName: "Administrator (built-in)", Changed: "2019-03-04 10:11:12",
		Decryptable: true, ItemAgeDays: 2000, Linked: true, PartEnabled: true, LocalAccount: true,
		PrivilegedVia: []string{}, Status: "compte local, GPO appliquée",
	}
	for _, o := range opts {
		o(&g)
	}
	return g
}

// ur construit SeDebugPrivilege accordé à alice par une GPO appliquée à un DC.
func ur(name string, opts ...func(*enrich.GPOUserRight)) enrich.GPOUserRight {
	u := enrich.GPOUserRight{
		Name: "GPO / " + name, GPO: "GPO", Right: "SeDebugPrivilege", RightLabel: "Déboguer des programmes", Dangerous: true,
		Trustees: []string{"Administrators", "alice"}, OutsideTier0: []string{"alice"}, OpenToAll: []string{}, Tier0Domain: []string{},
		Linked: true, Computers: 1, Tier0Hosts: []string{"DC01$"}, DomainControllers: 1, OtherHosts: []string{},
	}
	for _, o := range opts {
		o(&u)
	}
	return u
}

func rights(us ...enrich.GPOUserRight) enrich.Result { return enrich.Result{GPOUserRights: us} }

// lg construit alice ajoutée aux Administrateurs d'un DC par groupes restreints.
func lg(name string, opts ...func(*enrich.GPOLocalGroup)) enrich.GPOLocalGroup {
	g := enrich.GPOLocalGroup{
		Name: "GPO / " + name, GPO: "GPO", Source: enrich.SourceRestrictedGroups, SourceLabel: "groupes restreints",
		Group: "Administrators", GroupSID: "S-1-5-32-544", Role: "admin", Replace: true,
		Members: []string{"Domain Admins", "alice"}, OutsideTier0: []string{"alice"}, OpenToAll: []string{},
		Tier0Domain: []string{"Domain Admins"}, BelowTier1: []string{},
		Linked: true, Computers: 1, Tier0Hosts: []string{"DC01$"}, DomainControllers: 1, Tier1Hosts: []string{}, OtherHosts: []string{},
	}
	for _, o := range opts {
		o(&g)
	}
	return g
}

func localGroups(gs ...enrich.GPOLocalGroup) enrich.Result { return enrich.Result{GPOLocalGroups: gs} }

// dch construit un DC durci (registre lu, tout conforme).
func dch(name string, opts ...func(*enrich.DCHardening)) enrich.DCHardening {
	h := enrich.DCHardening{
		Name: name, DNSHostName: strings.ToLower(strings.TrimSuffix(name, "$")) + ".corp.test", RegistryRead: true,
		LDAPSigning: 2, LDAPSigningOrigin: "registre du DC", LDAPSigningRequired: true,
		ChannelBinding: 2, ChannelBindingOrigin: "registre du DC", ChannelBindingAlways: true,
		LmCompatibilityLevel: 5, LmCompatibilityOrigin: "registre du DC",
		SMBSigningRequired: true, SMBSigningOrigin: "registre du DC",
		SpoolerStart: 4, SpoolerStartLabel: "désactivé", SpoolerStartOrigin: "registre du DC", SpoolerState: "stopped",
		KDCArmorLevel: 1, KDCArmorLabel: "pris en charge", KDCArmorOrigin: "registre du DC", KDCArmorSupported: true,
		WindowsBuild: 20348, WindowsVersion: "20348.4300", StrongMapping: enrich.StrongMappingEnforced, StrongMappingEnforced: true,
		StrongMappingReason: "build 20348.4300 à jour de septembre 2025 ou après : application complète imposée",
		SchannelMapping:     0x18, SchannelMappingLabel: "0x18 (S4U2Self, S4U2Self explicite)", SchannelMappingOrigin: "registre du DC (non configuré : défaut de Windows)",
		CoercionProbed: true, CoercionExposed: []string{}, CoercionUntested: []string{},
		SMBEncryptData: 1, SMBRejectUnencrypted: 1, SMBEncryptionRequired: true, SMBEncryptionOrigin: "registre du DC",
		SMBEncryptionLabel:           "chiffrement exigé pour tous les partages, clients sans chiffrement refusés",
		SMBClientEncryptionSupported: true, SMBClientEncryptionRequired: true, SMBClientEncryptionOrigin: "stratégie lue dans le registre du DC",
	}
	for _, o := range opts {
		o(&h)
	}
	return h
}

func dcs(hs ...enrich.DCHardening) enrich.Result { return enrich.Result{DCHardening: hs} }

// hh construit un ordinateur durci (valeurs NTLM conformes) ; rôle déduit du
// nom : DC* contrôleur de domaine, SRV* serveur, sinon poste.
func hh(name string, opts ...func(*enrich.HostHardening)) enrich.HostHardening {
	h := enrich.HostHardening{
		Name: name, Role: enrich.RoleWorkstation, RoleLabel: "poste de travail", GPOs: []string{},
		LmCompatibilityLevel: 5, LmCompatibilityOrigin: "GPO « NTLM »",
		NoLMHash: 1, NoLMHashOrigin: "défaut de Windows (aucune GPO ne le configure)",
		NTLMMinClientSec: 537395200, NTLMMinClientSecOrigin: "GPO « NTLM »",
		NTLMMinServerSec: 537395200, NTLMMinServerSecOrigin: "GPO « NTLM »",
		NTLMSessionSecure: true, NTLMSessionGaps: []string{}, AuditNTLMInDomain: -1,
		RunAsPPL: 2, RunAsPPLOrigin: "GPO « LSA »", LSAProtected: true, LSAProtectionState: enrich.StateEnabled, LSAProtectionLabel: "activée sans verrou UEFI",
		LsaCfgFlags: 2, LsaCfgFlagsOrigin: "GPO « CG »", VBS: 1, CredentialGuardState: enrich.StateEnabled,
		CredentialGuardLabel: "activé sans verrou UEFI", CredentialGuardEnabled: true, OperatingSystem: "Windows 11 Entreprise",
	}
	switch {
	case strings.HasPrefix(name, "DC"):
		h.Role, h.RoleLabel, h.AuditNTLMInDomain, h.AuditNTLMInDomainOrigin, h.NTLMAudited = enrich.RoleDC, "contrôleur de domaine", 7, "registre du DC", true
		h.Tier, h.OperatingSystem, h.CredentialGuardState, h.CredentialGuardEnabled = "tier0", "Windows Server 2022 Standard", enrich.StateNA, false
	case strings.HasPrefix(name, "SRV"):
		h.Role, h.RoleLabel, h.OperatingSystem = enrich.RoleServer, "serveur membre", "Windows Server 2022 Standard"
	}
	for _, o := range opts {
		o(&h)
	}
	return h
}

func hosts(hs ...enrich.HostHardening) enrich.Result { return enrich.Result{HostHardening: hs} }

// web construit un point d'inscription web : par défaut joignable, 401 avec
// Negotiate et NTLM, en HTTP.
func web(url string, opts ...func(*enrich.WebEnrollment)) enrich.WebEnrollment {
	w := enrich.WebEnrollment{URL: url, Kind: model.WebEnrollmentCertsrv, KindLabel: "inscription web",
		CAName: "CORP-CA", Host: "ca01.corp.local", Reachable: true, Status: 401,
		AuthSchemes: []string{"Negotiate", "NTLM"}, NTLMOffered: true, EPA: model.EPANA}
	for _, o := range opts {
		o(&w)
	}
	w.RelayableHTTP = !w.HTTPS && w.Reachable && w.Status == 401 && w.NTLMOffered
	w.RelayableHTTPS = w.HTTPS && w.Reachable && w.Status == 401 && w.NTLMOffered && w.EPA == model.EPANotRequired
	return w
}

func webs(ws ...enrich.WebEnrollment) enrich.Result { return enrich.Result{WebEnrollment: ws} }

func https(epa string) func(*enrich.WebEnrollment) {
	return func(w *enrich.WebEnrollment) {
		w.HTTPS, w.TLSVerified, w.EPA = true, true, epa
		if epa == model.EPANotRequired {
			w.EPADetail = "requête sans liaison de canal acceptée (statut 200)"
		}
	}
}

func psos(ps ...enrich.PasswordPolicy) enrich.Result { return enrich.Result{PasswordPolicies: ps} }

// pc construit un poste Windows actif, sans LAPS.
func pc(name string, opts ...func(*enrich.Computer)) enrich.Computer {
	c := enrich.Computer{
		Account:         acct(name, computer),
		DNSHostName:     strings.ToLower(name) + ".corp.local",
		OperatingSystem: "Windows 11 Entreprise", LAPSExpiredDays: -1,
	}
	for _, o := range opts {
		o(&c)
	}
	return c
}

func pcs(cs ...enrich.Computer) enrich.Result { return enrich.Result{Computers: cs} }

func users(as ...enrich.Account) []enrich.User {
	out := make([]enrich.User, len(as))
	for i, a := range as {
		out[i] = enrich.User{Account: a, IsManagedServiceAccount: a.Kind == enrich.AccountMSA}
	}
	return out
}

func msa(a enrich.Account) enrich.Account {
	a.Kind, a.PrimaryGroupID = enrich.AccountMSA, 515
	return a
}

// tpl construit un modèle publié, d'authentification client, ouvert à Domain Users.
func tpl(name string, opts ...func(*enrich.Template)) enrich.Template {
	t := enrich.Template{
		Name: name, DistinguishedName: "CN=" + name, SchemaVersion: 2, Published: true, PublishedBy: []string{"CORP-CA"},
		EffectiveEKUs: []string{model.EKUClientAuth}, AllowsAuthentication: true,
		LowPrivEnrollers: []string{"Domain Users"}, LowPrivWriters: []string{}, LinkedGroups: []string{},
		EnrollmentRights: []enrich.TrusteeRights{}, ACLRead: true,
	}
	for _, o := range opts {
		o(&t)
	}
	return t
}

// v1 construit un modèle de schéma v1 d'authentification serveur, à sujet
// fourni, ouvert à Domain Users.
func v1(name string, opts ...func(*enrich.Template)) enrich.Template {
	return tpl(name, append([]func(*enrich.Template){func(t *enrich.Template) {
		t.SchemaVersion, t.CertificateNameFlag = 1, 0x1
		t.EffectiveEKUs = []string{"1.3.6.1.5.5.7.3.1"}
		t.EnrollmentRights = []enrich.TrusteeRights{{Principal: &enrich.Principal{Name: "Domain Users", LowPrivileged: true}, Enroll: true}}
	}}, opts...)...)
}

func domain(opts ...func(*enrich.Domain)) enrich.Domain {
	d := enrich.Domain{
		Name: "corp.local", DomainFunctionalLevel: 7, FunctionalLevelLabel: "Windows Server 2016",
		MinPasswordLength: 14, Complexity: true, PasswordHistory: 24, MaxPasswordAgeDays: 0, LockoutThreshold: 20,
		MaxTicketAgeHours: 10, MaxRenewAgeDays: 7, MaxServiceAgeMinutes: 600, KerberosPolicyOrigin: "GPO « Default Domain Policy »",
	}
	for _, o := range opts {
		o(&d)
	}
	return d
}

type batchCase struct {
	id   string
	er   enrich.Result
	want []string // objets attendus, triés
	msg  string   // fragment attendu dans le message du premier objet
}

// msaObj construit un gMSA lisible par un seul serveur, hors tiering.
func msaObj(name string, opts ...func(*enrich.ManagedServiceAccount)) enrich.ManagedServiceAccount {
	m := enrich.ManagedServiceAccount{
		SAMAccountName: name, DistinguishedName: "CN=" + name + ",CN=Managed Service Accounts,DC=corp,DC=local",
		MSAKind: "gmsa", Enabled: true, MembershipKnown: true, PrivilegedVia: []string{}, ServicePrincipalNames: []string{},
		Readers: []string{"SRV01$"}, OpenReaders: []string{}, OutsideTier0Readers: []string{"SRV01$"}, UserReaders: []string{},
		ReaderDetails: []enrich.MSAReader{{Name: "SRV01$", Kind: "computer", Enabled: true}},
	}
	for _, o := range opts {
		o(&m)
	}
	return m
}

// lapsObj construit un serveur sans tier dont seul un groupe sans tier lit le mot de passe LAPS.
func lapsObj(name string, opts ...func(*enrich.LAPSComputer)) enrich.LAPSComputer {
	l := enrich.LAPSComputer{
		SAMAccountName: name, DistinguishedName: "CN=" + name + ",DC=corp,DC=local", Enabled: true,
		Role: "server", RoleLabel: "serveur membre", LAPS: "windows", ACLRead: true,
		ReaderDetails: []enrich.LAPSReader{}, Readers: []string{"GG-ADM-T2"}, OpenReaders: []string{},
		OutsideTier0Readers: []string{"GG-ADM-T2"}, UntieredReaders: []string{},
	}
	for _, o := range opts {
		o(&l)
	}
	return l
}

func lapsRes(ls ...enrich.LAPSComputer) enrich.Result { return enrich.Result{LAPSReaders: ls} }

// t2path construit un chemin direct (ReadLAPSPassword) vers un poste du Tier 2.
func t2path(name string, opt func(*enrich.ControlPath)) enrich.ControlPath {
	p := enrich.ControlPath{
		Name: name, SourceKind: "group", Enabled: true, Target: "PC-T201$", TargetKind: "computer",
		FirstTarget: "PC-T201$", FirstTargetDN: "CN=PC-T201,OU=T2,DC=corp,DC=local", Length: 1, Direct: true,
		Steps: []string{name + " : ReadLAPSPassword sur PC-T201$"}, Rights: []string{"ReadLAPSPassword"},
		LastRights: []string{"ReadLAPSPassword"}, TargetTier: 2,
	}
	opt(&p)
	return p
}

func t2paths(ps ...enrich.ControlPath) enrich.Result { return enrich.Result{Tier2Paths: ps} }

// deleg construit une délégation de réinitialisation à un groupe, à la racine du domaine.
func deleg(trustee string, opts ...func(*enrich.Delegation)) enrich.Delegation {
	d := enrich.Delegation{
		Name: "corp.local / " + trustee, Container: "corp.local", ContainerDN: "DC=corp,DC=local", ContainerKind: "domain",
		Broad: true, Trustee: trustee, TrusteeKind: "group", TrusteeEnabled: true,
		Rights: []string{"réinitialisation du mot de passe (sur user)"}, AppliesTo: []string{"user"}, ResetPassword: true,
	}
	for _, o := range opts {
		o(&d)
	}
	return d
}

func delegs(ds ...enrich.Delegation) enrich.Result { return enrich.Result{Delegations: ds} }

// foreign construit un membre d'un groupe Tier 0 venu d'un autre domaine de la forêt.
func foreign(name string, opts ...func(*enrich.ForeignMember)) enrich.ForeignMember {
	m := enrich.ForeignMember{
		Name: "Domain Admins / " + name, Group: "Domain Admins", GroupSID: "S-1-5-21-1-2-3-512", GroupDN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
		Member: name, MemberSID: "S-1-5-21-4-5-6-1105", MemberDN: "CN=" + name + ",CN=Users,DC=emea,DC=corp,DC=local",
		MemberKind: "user", Origin: enrich.OriginForest, MemberDomain: "emea.corp.local", Enabled: true,
	}
	for _, o := range opts {
		o(&m)
	}
	return m
}

func msas(ms ...enrich.ManagedServiceAccount) enrich.Result {
	return enrich.Result{ManagedServiceAccounts: ms}
}

func isDC(c *enrich.Computer) { dc(&c.Account) }

func unsupported(c *enrich.Computer) {
	c.OperatingSystem, c.OperatingSystemVersion = "Windows Server 2012 R2 Standard", "6.3 (9600)"
	c.OSSupportEnd, c.OSUnsupported = "2023-10-10", true
}

func lastLogon(days int) func(*enrich.Computer) {
	return func(c *enrich.Computer) { c.LastLogonDays = days }
}

func batchCases() []batchCase {
	// Comptes partagés par plusieurs règles de la collection accounts.
	accounts := func(as ...enrich.Account) enrich.Result {
		return enrich.Result{Accounts: as}
	}
	// Chemins de contrôle : par défaut, contrôle direct (GenericAll) d'un
	// groupe Tier 0 par un groupe non privilégié.
	// Autorité saine dont le registre a été lu.
	ca := func(name string, f func(*enrich.Authority)) enrich.Authority {
		a := enrich.Authority{
			Name: name, DNSHostName: strings.ToLower(name) + ".corp.local", RegistryRead: true,
			ActivePolicy: "CertificateAuthority_MicrosoftDefault.Policy", AutoIssue: true, EnforceEncryptRequest: true,
			LowPrivEnrollers: []string{"Authenticated Users"}, LowPrivManagers: []string{}, LowPrivOfficers: []string{},
		}
		f(&a)
		return a
	}
	// Approbation de forêt bidirectionnelle saine (filtrage des SID, AES).
	trust := func(partner string, f func(*enrich.Trust)) enrich.Trust {
		t := enrich.Trust{
			Partner: partner, FlatName: strings.ToUpper(strings.Split(partner, ".")[0]),
			Direction: "bidirectionnelle", Inbound: true, Outbound: true, Kind: "forêt", Forest: true,
			Transitive: true, SIDFiltering: true, AES: true, ChangedDays: 10, Attributes: model.TrustForestTransitive,
		}
		f(&t)
		return t
	}
	external := func(t *enrich.Trust) { t.Kind, t.Forest, t.External, t.Transitive = "externe", false, true, false }
	inboundOnly := func(t *enrich.Trust) { t.Direction, t.Outbound = "entrante", false }
	trusts := func(ts ...enrich.Trust) enrich.Result { return enrich.Result{Trusts: ts} }
	paths := func(ps ...enrich.ControlPath) enrich.Result {
		return enrich.Result{ControlPaths: ps}
	}
	// Journaux d'un DC : par défaut conforme (journal 2 Go, ligne de commande,
	// blocs de script et transfert d'événements).
	evlog := func(name string, f func(*enrich.DCEventLog)) enrich.DCEventLog {
		e := enrich.DCEventLog{Name: name, RegistryRead: true, SecLogSizeMB: 2048, SecLogSizeOrigin: "stratégie (GPO)",
			CmdLineAudit: true, ScriptBlockLogging: true, EventForwarding: true, Subscriptions: 1}
		f(&e)
		return e
	}
	eventLogs := func(es ...enrich.DCEventLog) enrich.Result { return enrich.Result{DCEventLogs: es} }
	// SACL des objets sensibles : par défaut lisible et complète.
	sacl := func(name, role string, f func(*enrich.SACLCheck)) enrich.SACLCheck {
		c := enrich.SACLCheck{Name: name, Role: role, Readable: true, Entries: 3, Missing: []string{}}
		f(&c)
		return c
	}
	saclChecks := func(cs ...enrich.SACLCheck) enrich.Result { return enrich.Result{SACLChecks: cs} }
	attackPaths := func(ps ...enrich.ControlPath) enrich.Result {
		return enrich.Result{AttackPaths: ps}
	}
	path := func(name string, f func(*enrich.ControlPath)) enrich.ControlPath {
		p := enrich.ControlPath{
			Name: name, SourceKind: "group", Enabled: true,
			Target: "Domain Admins", TargetKind: "group",
			TargetDN:    "CN=Domain Admins,CN=Users,DC=corp,DC=local",
			FirstTarget: "Domain Admins", FirstTargetDN: "CN=Domain Admins,CN=Users,DC=corp,DC=local",
			Length: 1, Direct: true, LastRights: []string{"GenericAll"},
			Steps:      []string{name + " : GenericAll sur Domain Admins"},
			Rights:     []string{"GenericAll"},
			Privileged: true,
		}
		f(&p)
		return p
	}
	// Chemins vers le Tier 1 : par défaut, contrôle total de l'UO des serveurs
	// Tier 1 par un groupe sans tier.
	t1paths := func(ps ...enrich.ControlPath) enrich.Result { return enrich.Result{Tier1Paths: ps} }
	t1path := func(name string, f func(*enrich.ControlPath)) enrich.ControlPath {
		dn := "OU=SERVERS,OU=T1,OU=ADMIN,DC=corp,DC=local"
		p := enrich.ControlPath{
			Name: name, SourceKind: "group", Enabled: true, Target: "SERVERS", TargetKind: "ou", TargetDN: dn,
			FirstTarget: "SERVERS", FirstTargetDN: dn, Length: 1, Direct: true, LastRights: []string{"GenericAll"},
			Steps: []string{name + " : GenericAll sur SERVERS"}, Rights: []string{"GenericAll"}, TargetTier: 1,
		}
		f(&p)
		return p
	}
	servers := func(ms ...enrich.MemberServer) enrich.Result { return enrich.Result{MemberServers: ms} }
	srv := func(name, tier string, opts ...func(*enrich.Computer)) enrich.MemberServer {
		c := pc(name, func(c *enrich.Computer) {
			c.OperatingSystem, c.Tier = "Windows Server 2022 Standard", tier
			c.DistinguishedName = "CN=" + name + ",OU=Serveurs,DC=corp,DC=local"
		})
		for _, o := range opts {
			o(&c)
		}
		reason := map[string]string{enrich.TierNone: "hors des UO de tiering", enrich.Tier2: "rangé dans le Tier 2 (postes de travail)",
			enrich.Tier1: "rangé sous OU=T1", enrich.Tier0: "serveur d'autorité de certification"}[tier]
		return enrich.MemberServer{Computer: c, ParentDN: "OU=Serveurs,DC=corp,DC=local", TierReason: reason}
	}
	return []batchCase{
		{"RMP-PROTO-041", pcs(
			pc("hit_dc$", isDC, unsupported), pc("ok_dc$", isDC), pc("ok_srv$", unsupported),
		), []string{"hit_dc$"}, "support terminé"},
		{"RMP-PROTO-042", pcs(
			pc("hit_pc$", unsupported), pc("ok_pc$"), pc("ok_dc$", isDC, unsupported),
			pc("ok_stale$", unsupported, lastLogon(200)),
		), []string{"hit_pc$"}, "support terminé"},
		{"RMP-PRIV-017", enrich.Result{Users: users(
			acct("hit_guest", func(a *enrich.Account) { a.RID = 501 }),
			acct("ok_guest_off", disabled, func(a *enrich.Account) { a.RID = 501 }),
			acct("ok_user"),
		)}, []string{"hit_guest"}, "Invité activé"},
		{"RMP-PRIV-018", enrich.Result{Users: users(
			acct("hit_old", func(a *enrich.Account) { a.LastLogonDays = 181 }),
			acct("hit_never", func(a *enrich.Account) { a.LastLogonDays = -1 }),
			acct("ok_new", func(a *enrich.Account) { a.LastLogonDays, a.CreatedDays = -1, 10 }),
			acct("ok_recent", func(a *enrich.Account) { a.LastLogonDays = 180 }),
			acct("ok_priv", priv, func(a *enrich.Account) { a.LastLogonDays = 900 }),
			acct("ok_off", disabled, func(a *enrich.Account) { a.LastLogonDays = 900 }),
			msa(acct("ok_gmsa$", func(a *enrich.Account) { a.LastLogonDays = 900 })),
		)}, []string{"hit_never", "hit_old"}, "jamais connecté"},
		{"RMP-PRIV-019", pcs(
			pc("hit_old$", lastLogon(400)), pc("ok_pc$"), pc("ok_dc$", isDC, lastLogon(400)),
		), []string{"hit_old$"}, "dernière connexion"},
		{"RMP-PRIV-020", enrich.Result{Accounts: []enrich.Account{
			acct("hit_svc", func(a *enrich.Account) { a.DescriptionSecret = true }),
			acct("ok_user"),
		}}, []string{"hit_svc"}, "paraît contenir un mot de passe"},

		{"RMP-KRB-014", enrich.Result{Accounts: []enrich.Account{
			acct("hit_svc", func(a *enrich.Account) { a.HiddenSPNs = []string{"HTTP/a<U+200B>b"} }),
			acct("ok_user"),
		}}, []string{"hit_svc"}, "HTTP/a<U+200B>b"},
		{"RMP-KRB-015", enrich.Result{Accounts: []enrich.Account{
			acct("hit_svc", func(a *enrich.Account) { a.DelegatesToKrbtgt, a.DelegatesTo = true, []string{"krbtgt/CORP.TEST"} }),
			acct("ok_user"),
		}}, []string{"hit_svc"}, "krbtgt/CORP.TEST"},
		{"RMP-PRIV-024", enrich.Result{Users: []enrich.User{
			{Account: acct("hit_adm", priv), PwdMetadataRead: true, PwdDateForged: true, PwdDateWritten: "2026-12-01", PwdRealChange: "2019-01-01"},
			{Account: acct("ok_adm", priv), PwdMetadataRead: true},
			{Account: acct("ok_user"), PwdMetadataRead: true, PwdDateForged: true},
		}}, []string{"hit_adm"}, "réécrite le 2026-12-01, dernier changement réel le 2019-01-01"},
		{"RMP-ACL-026", enrich.Result{DMSACreators: []enrich.DMSACreator{
			{Name: "hit / GG-HELP", Container: "hit", ContainerDN: "OU=hit,DC=corp,DC=local", Trustee: "GG-HELP", TrusteeSID: "S-1-5-21-1-2-3-1200", Right: "création d'objets"},
		}}, []string{"hit / GG-HELP"}, "GG-HELP peut créer un dMSA dans OU=hit,DC=corp,DC=local"},
		{"RMP-ACL-027", enrich.Result{Users: []enrich.User{
			{Account: acct("hit_dmsa"), MSAKind: "dmsa", Supersedes: "adm", SupersedesPrivileged: true},
			{Account: acct("ok_dmsa"), MSAKind: "dmsa", Supersedes: "svc"},
			{Account: acct("ok_user")},
		}}, []string{"hit_dmsa"}, "successeur du compte privilégié adm"},
		{"RMP-PRIV-022", enrich.Result{Users: []enrich.User{
			{Account: acct("hit_user"), UserPrincipalName: "admin", UPNCollision: "admin", UPNCollisionPrivileged: true},
			{Account: acct("ok_user"), UserPrincipalName: "ok@corp.test"},
		}}, []string{"hit_user"}, "égal au compte admin, privilégié"},
		{"RMP-PRIV-023", enrich.Result{Computers: []enrich.Computer{
			{Account: acct("hit_pc$"), DNSHostName: "dc01.corp.test", BorrowedDCName: "DC01$"},
			{Account: acct("ok_pc$"), DNSHostName: "ok.corp.test"},
		}}, []string{"hit_pc$"}, "contrôleur de domaine DC01$"},

		{"RMP-PROTO-043", enrich.Result{DCSubnets: []enrich.DCSubnet{
			{Name: "hit_dc$", Uncovered: "10.0.9.1"}, {Name: "ok_dc$", Covered: true},
		}}, []string{"hit_dc$"}, "hors de tout sous-réseau"},
		{"RMP-PROTO-044", enrich.Result{ADBackups: []enrich.ADBackup{
			{Name: "hit.old", LastBackup: "2026-01-01", AgeDays: 31}, {Name: "hit.never", AgeDays: -1}, {Name: "ok.test", AgeDays: 30},
		}}, []string{"hit.never", "hit.old"}, "aucune sauvegarde"},
		{"RMP-PRIV-021", enrich.Result{RODCPolicies: []enrich.RODCPolicy{
			{Name: "hit_rodc$", PrivilegedAllowed: []string{"adm"}, OpenAllowed: []string{}, MissingDenied: []string{}},
			{Name: "ok_rodc$", PrivilegedAllowed: []string{}, OpenAllowed: []string{}, MissingDenied: []string{}},
		}}, []string{"hit_rodc$"}, "mis en cache : adm"},
		{"RMP-PROTO-045", enrich.Result{DNSZones: []enrich.DNSZone{
			{Name: "hit.test", NonSecureUpdates: true}, {Name: "ok.test"},
		}}, []string{"hit.test"}, "non sécurisées"},

		{"RMP-PRIV-016", enrich.Result{Users: users(
			acct("hit_user", func(a *enrich.Account) { a.PasswordNotRequired = true }),
			acct("ok_user"),
			acct("ok_off", disabled, func(a *enrich.Account) { a.PasswordNotRequired = true }),
			msa(acct("ok_gmsa$", func(a *enrich.Account) { a.PasswordNotRequired = true })),
		)}, []string{"hit_user"}, "PASSWD_NOTREQD"},

		{"RMP-PRIV-001", enrich.Result{Users: users(
			acct("hit_adm", priv, func(a *enrich.Account) { a.PasswordNeverExpires = true }),
			acct("ok_user", func(a *enrich.Account) { a.PasswordNeverExpires = true }),
			acct("ok_adm", priv),
			acct("ok_off", priv, disabled, func(a *enrich.Account) { a.PasswordNeverExpires = true }),
			msa(acct("ok_gmsa$", priv, func(a *enrich.Account) { a.PasswordNeverExpires = true })),
		)}, []string{"hit_adm"}, "sans expiration"},

		{"RMP-PRIV-002", enrich.Result{Users: users(
			acct("hit_old", priv, pwdAge(1200)),
			acct("ok_recent", priv, pwdAge(1000)),
			acct("ok_unpriv", pwdAge(4000)),
			acct("ok_unset", priv, pwdAge(-1)),
			acct("krbtgt", priv, pwdAge(4000), func(a *enrich.Account) { a.RID = 502 }),
		)}, []string{"hit_old"}, "1200 jours"},

		{"RMP-PRIV-003", enrich.Result{Users: users(
			acct("krbtgt", disabled, pwdAge(800), func(a *enrich.Account) { a.RID = 502 }),
			acct("ok_old_user", pwdAge(800)),
		)}, []string{"krbtgt"}, "800 jours"},

		{"RMP-KRB-013", enrich.Result{Users: users(
			acct("krbtgt", pwdAge(200), func(a *enrich.Account) { a.RID, a.KeyVersion = 502, 6 }),
			acct("hit_never_rotated_twice", pwdAge(30), func(a *enrich.Account) { a.RID, a.KeyVersion = 502, 3 }),
			acct("ok_recent", pwdAge(30), func(a *enrich.Account) { a.RID, a.KeyVersion = 502, 6 }),
			acct("ok_unknown_version", pwdAge(30), func(a *enrich.Account) { a.RID = 502 }),
			acct("ok_older_than_a_year", pwdAge(800), func(a *enrich.Account) { a.RID, a.KeyVersion = 502, 2 }), // RMP-PRIV-003
			acct("ok_not_krbtgt", pwdAge(200)),
		)}, []string{"hit_never_rotated_twice", "krbtgt"}, "mot de passe inchangé depuis 30 jours, version de clé 3"},

		{"RMP-PRIV-004", enrich.Result{Users: users(
			acct("hit_dormant", priv, func(a *enrich.Account) { a.LastLogonDays = 200 }),
			acct("hit_never", priv, func(a *enrich.Account) { a.LastLogonDays, a.CreatedDays = -1, 365 }),
			acct("ok_new", priv, func(a *enrich.Account) { a.LastLogonDays, a.CreatedDays = -1, 10 }),
			acct("ok_active", priv),
			acct("ok_off", priv, disabled, func(a *enrich.Account) { a.LastLogonDays = 900 }),
		)}, []string{"hit_dormant", "hit_never"}, "il y a 200 jours"},

		{"RMP-PRIV-005", enrich.Result{Users: users(
			acct("hit_pg512", func(a *enrich.Account) { a.PrimaryGroupID = 512 }),
			acct("ok_guest", func(a *enrich.Account) { a.PrimaryGroupID = 514 }),
			acct("ok_user"),
			msa(acct("ok_gmsa$")),
		)}, []string{"hit_pg512"}, "primaryGroupID = 512"},

		{"RMP-PRIV-006", enrich.Result{Groups: []enrich.Group{
			{SAMAccountName: "DnsAdmins", Members: []string{"jdoe"}},
			{SAMAccountName: "DnsUpdateProxy", Members: []string{"dhcp$"}},
		}}, []string{"DnsAdmins"}, "1 membre(s) (jdoe)"},

		{"RMP-PRIV-007", enrich.Result{Users: users(
			acct("hit_orphan", func(a *enrich.Account) { a.AdminCount = true }),
			acct("ok_adm", priv),
			acct("ok_plain"),
		)}, []string{"hit_orphan"}, "adminCount = 1"},

		{"RMP-KRB-002", accounts(
			acct("hit_adm", priv, func(a *enrich.Account) { a.PreauthNotRequired = true }),
			acct("ok_user", func(a *enrich.Account) { a.PreauthNotRequired = true }),
			acct("ok_adm", priv),
		), []string{"hit_adm"}, "pré-authentification désactivée"},

		{"RMP-KRB-003", accounts(
			acct("hit_user", func(a *enrich.Account) { a.PreauthNotRequired = true }),
			acct("ok_adm", priv, func(a *enrich.Account) { a.PreauthNotRequired = true }),
			acct("ok_off", disabled, func(a *enrich.Account) { a.PreauthNotRequired = true }),
		), []string{"hit_user"}, "(user)"},

		{"RMP-KRB-004", accounts(
			acct("HIT-SRV$", computer, func(a *enrich.Account) { a.UnconstrainedDelegation = true }),
			acct("DC01$", dc, func(a *enrich.Account) { a.UnconstrainedDelegation = true }),
			acct("ok_srv$", computer),
		), []string{"HIT-SRV$"}, "délégation non contrainte"},

		{"RMP-KRB-005", accounts(
			acct("hit_desonly", func(a *enrich.Account) { a.DESOnly = true }),
			acct("hit_desenc", func(a *enrich.Account) { a.DESAllowed = true }),
			acct("ok_aes", aesOnly),
		), []string{"hit_desenc", "hit_desonly"}, "DES déclaré"},

		{"RMP-KRB-006", accounts(
			acct("hit_svc", func(a *enrich.Account) {
				a.DelegatesToDC, a.ProtocolTransition = true, true
				a.DelegatesTo = []string{"ldap/dc01.corp.local"}
			}),
			acct("ok_svc", func(a *enrich.Account) { a.DelegatesTo = []string{"HTTP/web01.corp.local"} }),
			acct("DC02$", dc, func(a *enrich.Account) { a.DelegatesToDC = true }),
		), []string{"hit_svc"}, "avec transition de protocole"},

		{"RMP-KRB-007", enrich.Result{Users: users(
			acct("hit_svc", withSPN, rc4),
			acct("ok_aes", withSPN, aesOnly),
			acct("ok_nospn", rc4),
			msa(acct("ok_gmsa$", withSPN, rc4)),
		)}, []string{"hit_svc"}, "RC4 accepté"},

		{"RMP-ACL-007", trusts(
			trust("hit.external", func(t *enrich.Trust) { external(t); t.SIDFiltering = false }),
			trust("ok.filtered", external),
			trust("ok.inbound", func(t *enrich.Trust) { external(t); inboundOnly(t); t.SIDFiltering = false }),
			trust("ok.forest", func(*enrich.Trust) {}),
		), []string{"hit.external"}, "filtrage des SID désactivé"},

		{"RMP-ACL-008", trusts(
			trust("hit.forest", func(t *enrich.Trust) { t.SIDHistoryEnabled, t.SIDFiltering = true, false }),
			trust("ok.inbound", func(t *enrich.Trust) { inboundOnly(t); t.SIDHistoryEnabled = true }),
			trust("ok.forest", func(*enrich.Trust) {}),
		), []string{"hit.forest"}, "historique des SID accepté"},

		{"RMP-KRB-008", trusts(
			trust("hit.tgt", func(t *enrich.Trust) { t.TGTDelegation = true }),
			trust("ok.outbound", func(t *enrich.Trust) { t.Direction, t.Inbound, t.TGTDelegation = "sortante", false, true }),
			trust("ok.forest", func(*enrich.Trust) {}),
		), []string{"hit.tgt"}, "délégation de TGT autorisée"},

		{"RMP-KRB-009", trusts(
			trust("hit.stale", func(t *enrich.Trust) { t.ChangedDays = 800 }),
			trust("ok.mit", func(t *enrich.Trust) { t.Kind, t.Forest, t.MIT, t.ChangedDays = "MIT", false, true, 800 }),
			trust("ok.unknown", func(t *enrich.Trust) { t.ChangedDays = -1 }),
			trust("ok.fresh", func(*enrich.Trust) {}),
		), []string{"hit.stale"}, "inchangé depuis 800 jours"},

		{"RMP-KRB-010", trusts(
			trust("hit.rc4", func(t *enrich.Trust) { t.AES, t.RC4Only = false, true }),
			trust("ok.default", func(t *enrich.Trust) { t.AES = false }),
			trust("ok.mit", func(t *enrich.Trust) { t.MIT, t.RC4Only = true, true }),
		), []string{"hit.rc4"}, "RC4 seul"},

		{"RMP-PRIV-008", accounts(
			acct("hit_inject", func(a *enrich.Account) {
				a.SIDHistoryCount, a.SIDHistory = 1, []string{"S-1-5-21-1-2-3-512"}
				a.DangerousSIDHistory = []string{"Domain Admins (S-1-5-21-1-2-3-512)"}
			}),
			acct("ok_migrated", func(a *enrich.Account) { a.SIDHistoryCount, a.SIDHistory = 1, []string{"S-1-5-21-9-9-9-1500"} }),
			acct("ok_plain"),
		), []string{"hit_inject"}, "Domain Admins (S-1-5-21-1-2-3-512)"},

		{"RMP-PRIV-009", accounts(
			acct("hit_migrated", func(a *enrich.Account) { a.SIDHistoryCount, a.SIDHistory = 1, []string{"S-1-5-21-9-9-9-1500"} }),
			acct("ok_disabled", disabled, func(a *enrich.Account) { a.SIDHistoryCount, a.SIDHistory = 1, []string{"S-1-5-21-9-9-9-1501"} }),
			acct("ok_dangerous", func(a *enrich.Account) {
				a.SIDHistoryCount, a.SIDHistory = 1, []string{"S-1-5-21-1-2-3-512"}
				a.DangerousSIDHistory = []string{"Domain Admins"}
			}),
			acct("ok_plain"),
		), []string{"hit_migrated"}, "S-1-5-21-9-9-9-1500"},

		{"RMP-PROTO-007", psos(
			pso("HitShort", func(p *enrich.PasswordPolicy) { p.MinPasswordLength = 8 }),
			pso("HitSimple", func(p *enrich.PasswordPolicy) { p.Complexity = false }),
			pso("OkUnused", func(p *enrich.PasswordPolicy) { p.MinPasswordLength, p.Accounts = 6, []string{} }),
			pso("OkUnreadable", func(p *enrich.PasswordPolicy) { p.Readable, p.MinPasswordLength, p.Complexity = false, 0, false }),
			pso("OkStrong"),
		), []string{"HitShort", "HitSimple"}, "longueur minimale 8"},

		{"RMP-PROTO-008", psos(
			pso("HitReversible", func(p *enrich.PasswordPolicy) { p.ReversibleEncryption = true }),
			pso("OkUnused", func(p *enrich.PasswordPolicy) { p.ReversibleEncryption, p.Accounts = true, []string{} }),
			pso("OkStrong"),
		), []string{"HitReversible"}, "chiffrement réversible activé pour 1 compte(s) actif(s) (user-HitReversible)"},

		{"RMP-PROTO-009", psos(
			pso("HitNoLockout", func(p *enrich.PasswordPolicy) { p.LockoutThreshold = 0 }),
			pso("OkServiceLong", func(p *enrich.PasswordPolicy) { p.LockoutThreshold, p.MinPasswordLength = 0, 30 }),
			pso("OkLockout"),
		), []string{"HitNoLockout"}, "aucun verrouillage, longueur minimale 14"},

		{"RMP-PRIV-010", accounts(
			acct("hit_admin", priv, func(a *enrich.Account) {
				a.PSO, a.EffectiveMinPasswordLength, a.EffectiveComplexity, a.WeakerPasswordPolicy = "PSO-Faible", 8, true, true
			}),
			acct("ok_user_weak", func(a *enrich.Account) { a.PSO, a.WeakerPasswordPolicy = "PSO-Faible", true }),
			acct("ok_admin_disabled", priv, disabled, func(a *enrich.Account) { a.WeakerPasswordPolicy = true }),
			acct("ok_admin_strong", priv, func(a *enrich.Account) { a.PSO, a.EffectiveMinPasswordLength = "PSO-Admins", 16 }),
		), []string{"hit_admin"}, "PSO PSO-Faible, longueur minimale 8"},

		{"RMP-PROTO-010", pcs(
			pc("PC-HIT"),
			pc("SRV-HIT", func(c *enrich.Computer) { c.OperatingSystem, c.LastLogonDays = "Windows Server 2022 Standard", 60 }),
			pc("PC-LAPS", func(c *enrich.Computer) { c.LAPS, c.LAPSExpiredDays = "windows", 0 }),
			pc("PC-LEGACY", func(c *enrich.Computer) { c.LAPS, c.LAPSExpiredDays = "legacy", 0 }),
			pc("DC-OK", func(c *enrich.Computer) { dc(&c.Account) }),
			pc("PC-STALE", func(c *enrich.Computer) { c.LastLogonDays = 200 }),
			pc("PC-NEVER", func(c *enrich.Computer) { c.LastLogonDays = -1 }),
			pc("PC-OFF", func(c *enrich.Computer) { disabled(&c.Account) }),
			pc("NAS-OK", func(c *enrich.Computer) { c.OperatingSystem = "Samba" }),
		), []string{"PC-HIT", "SRV-HIT"}, "PC-HIT (Windows 11 Entreprise, dernière connexion il y a 1 jour(s)) : aucun mot de passe LAPS"},

		{"RMP-PROTO-011", pcs(
			pc("PC-STUCK", func(c *enrich.Computer) { c.LAPS, c.LAPSExpiredDays = "windows", 120 }),
			pc("PC-RECENT", func(c *enrich.Computer) { c.LAPS, c.LAPSExpiredDays = "windows", 10 }),
			pc("PC-ASLEEP", func(c *enrich.Computer) { c.LAPS, c.LAPSExpiredDays, c.LastLogonDays = "legacy", 120, 90 }),
			pc("PC-NOLAPS"),
		), []string{"PC-STUCK"}, "Windows LAPS) expiré depuis 120 jours"},

		{"RMP-ACL-012", msas(
			msaObj("hit_open$", func(m *enrich.ManagedServiceAccount) {
				m.OpenReaders, m.Readers = []string{"Domain Computers"}, []string{"Domain Computers", "SRV01$"}
			}),
			msaObj("ok_priv$", func(m *enrich.ManagedServiceAccount) { m.Privileged, m.OpenReaders = true, []string{"Domain Users"} }),
			msaObj("ok_servers$"),
		), []string{"hit_open$"}, "hit_open$ (gmsa) : mot de passe récupérable par Domain Computers (lecteurs : Domain Computers, SRV01$)."},
		{"RMP-ACL-013", msas(
			msaObj("hit_t0$", func(m *enrich.ManagedServiceAccount) {
				m.Tier, m.OutsideTier0Readers, m.Readers = "tier0", []string{"SRV-T1$"}, []string{"SRV-T0$", "SRV-T1$"}
			}),
			msaObj("ok_t0$", func(m *enrich.ManagedServiceAccount) {
				m.Tier, m.Readers, m.OutsideTier0Readers = "tier0", []string{"SRV-T0$"}, []string{}
			}),
			msaObj("ok_priv$", func(m *enrich.ManagedServiceAccount) {
				m.Tier, m.Privileged, m.OutsideTier0Readers = "tier0", true, []string{"SRV-T1$"}
			}),
			msaObj("ok_t1$", func(m *enrich.ManagedServiceAccount) { m.Tier, m.OutsideTier0Readers = "tier1", []string{"SRV-T1$"} }),
		), []string{"hit_t0$"}, "hit_t0$ (gmsa, Tier 0) : mot de passe récupérable hors du Tier 0 par SRV-T1$ (lecteurs : SRV-T0$, SRV-T1$)."},
		{"RMP-ACL-014", msas(
			msaObj("hit_user$", func(m *enrich.ManagedServiceAccount) {
				m.MSAKind, m.UserReaders, m.Readers = "dmsa", []string{"jdupont"}, []string{"SRV01$", "jdupont"}
			}),
			msaObj("ok_servers$"),
		), []string{"hit_user$"}, "hit_user$ (dmsa) : mot de passe récupérable par le(s) compte(s) utilisateur jdupont (lecteurs : SRV01$, jdupont)."},

		{"RMP-ACL-015", lapsRes(
			lapsObj("HIT-CA$", func(l *enrich.LAPSComputer) {
				l.Tier, l.OutsideTier0Readers, l.Readers = "tier0", []string{"GG-ADM-T1"}, []string{"GG-ADM-T0", "GG-ADM-T1"}
			}),
			lapsObj("OK-T0$", func(l *enrich.LAPSComputer) {
				l.Tier, l.Readers, l.OutsideTier0Readers = "tier0", []string{"GG-ADM-T0"}, []string{}
			}),
			lapsObj("OK-DC$", func(l *enrich.LAPSComputer) {
				l.Tier, l.Privileged, l.OutsideTier0Readers = "tier0", true, []string{"Helpdesk"}
			}),
			lapsObj("OK-T1$", func(l *enrich.LAPSComputer) { l.Tier, l.OutsideTier0Readers = "tier1", []string{"GG-ADM-T1"} }),
		), []string{"HIT-CA$"}, "HIT-CA$ (serveur membre, Tier 0, LAPS windows) : mot de passe lisible hors du Tier 0 par GG-ADM-T1 (lecteurs : GG-ADM-T0, GG-ADM-T1)."},
		{"RMP-ACL-016", lapsRes(
			lapsObj("HIT-PC$", func(l *enrich.LAPSComputer) {
				l.Tier, l.OpenReaders, l.Readers = "tier2", []string{"Domain Users"}, []string{"Domain Users"}
			}),
			lapsObj("OK-DC$", func(l *enrich.LAPSComputer) { l.Privileged, l.OpenReaders = true, []string{"Domain Users"} }),
			lapsObj("OK-PC$"),
		), []string{"HIT-PC$"}, "HIT-PC$ (serveur membre, tier2, LAPS windows) : mot de passe lisible par Domain Users (lecteurs : Domain Users)."},
		{"RMP-ACL-017", lapsRes(
			lapsObj("HIT-PC$", func(l *enrich.LAPSComputer) {
				l.Tier, l.RoleLabel, l.UntieredReaders, l.Readers = "tier2", "poste de travail", []string{"Helpdesk"}, []string{"GG-ADM-T2", "Helpdesk"}
			}),
			lapsObj("OK-PC$", func(l *enrich.LAPSComputer) { l.Tier = "tier2" }),
			lapsObj("OK-SRV$", func(l *enrich.LAPSComputer) { l.UntieredReaders = []string{"Helpdesk"} }),
		), []string{"HIT-PC$"}, "HIT-PC$ (poste de travail, Tier 2, LAPS windows) : mot de passe lisible hors tiering par Helpdesk (lecteurs : GG-ADM-T2, Helpdesk)."},

		{"RMP-ACL-018", t2paths(
			t2path("hit_helpdesk", func(p *enrich.ControlPath) {}),
			t2path("hit_chain", func(p *enrich.ControlPath) { p.Direct, p.Length = false, 2 }),
		), []string{"hit_chain", "hit_helpdesk"}, "hit_chain (group) atteint PC-T201$ (Tier 2) : hit_chain : ReadLAPSPassword sur PC-T201$."},
		{"RMP-ACL-019", delegs(
			deleg("hit_root", func(d *enrich.Delegation) {}),
			deleg("hit_users", func(d *enrich.Delegation) {
				d.Name, d.ContainerKind, d.Container, d.ContainerDN = "Users / hit_users", "container", "Users", "CN=Users,DC=corp,DC=local"
			}),
			deleg("ok_ou", func(d *enrich.Delegation) {
				d.ContainerKind, d.Container, d.ContainerDN = "ou", "STAFF", "OU=STAFF,DC=corp,DC=local"
			}),
			deleg("ok_noreset", func(d *enrich.Delegation) {
				d.ResetPassword, d.Rights = false, []string{"écriture de member (sur group)"}
			}),
		), []string{"Users / hit_users", "corp.local / hit_root"}, "hit_users (group) peut réinitialiser les mots de passe depuis Users (CN=Users,DC=corp,DC=local) : réinitialisation du mot de passe (sur user)."},
		{"RMP-ACL-020", delegs(
			deleg("hit_user", func(d *enrich.Delegation) { d.TrusteeKind = "user" }),
			deleg("ok_group"),
		), []string{"corp.local / hit_user"}, "hit_user (compte utilisateur) détient sur corp.local (DC=corp,DC=local) : réinitialisation du mot de passe (sur user)."},

		{"RMP-ACL-009", t1paths(
			t1path("hit_helpdesk", func(p *enrich.ControlPath) {}),
			t1path("hit_member", func(p *enrich.ControlPath) {
				p.SourceKind, p.Direct, p.Length = "user", false, 1
				p.Target, p.TargetKind, p.FirstTarget, p.FirstTargetDN = "GG-ADM-T1", "group", "", ""
				p.Steps, p.Rights, p.LastRights = []string{"hit_member est membre de GG-ADM-T1"}, []string{}, []string{}
			}),
			t1path("hit_everyone", func(p *enrich.ControlPath) { p.OpenToAll, p.SourceKind = true, "wellknown" }),
			t1path("ok_chain", func(p *enrich.ControlPath) { p.Direct, p.Length = false, 2 }),
		), []string{"hit_everyone", "hit_helpdesk", "hit_member"}, "hit_everyone (wellknown, ouvert à tous) atteint SERVERS (Tier 1)"},
		{"RMP-ACL-010", t1paths(
			t1path("hit_chain", func(p *enrich.ControlPath) {
				p.Direct, p.Length = false, 2
				p.Steps = []string{"hit_chain : AddMember sur GG-Delegation", "GG-Delegation : WriteGPLink sur SERVERS"}
			}),
			t1path("ok_direct", func(p *enrich.ControlPath) {}),
			t1path("ok_member", func(p *enrich.ControlPath) { p.Direct, p.Length = false, 1 }),
		), []string{"hit_chain"}, "hit_chain : AddMember sur GG-Delegation ; GG-Delegation : WriteGPLink sur SERVERS"},
		{"RMP-ACL-011", servers(
			srv("SRV-HIT", enrich.TierNone),
			srv("SRV-T1", enrich.Tier1),
			srv("SRV-T2", enrich.Tier2, func(c *enrich.Computer) { c.DistinguishedName = "CN=SRV-T2,OU=COMPUTERS,OU=T2,DC=corp,DC=local" }),
			srv("SRV-CA", enrich.Tier0),
			srv("SRV-STALE", enrich.TierNone, func(c *enrich.Computer) { c.LastLogonDays = 200 }),
			srv("SRV-OFF", enrich.TierNone, func(c *enrich.Computer) { disabled(&c.Account) }),
		), []string{"SRV-HIT"}, "SRV-HIT (Windows Server 2022 Standard, dernière connexion il y a 1 jour(s)) est rangé dans OU=Serveurs,DC=corp,DC=local : hors des UO de tiering."},

		{"RMP-PROTO-012", enrich.Result{GPPPasswords: []enrich.GPPPassword{
			gpp("hit_local", func(g *enrich.GPPPassword) {}),
			gpp("hit_unlinked", func(g *enrich.GPPPassword) { g.Linked, g.Status = false, "compte local, GPO non liée" }),
			gpp("hit_priv", func(g *enrich.GPPPassword) {
				g.Kind, g.Item, g.UserName, g.Account, g.Privileged = "ScheduledTasks", "Backup", `CORP\adm`, "adm", true
				g.LocalAccount, g.Status = false, "compte du domaine PRIVILÉGIÉ (Domain Admins), GPO appliquée"
			}),
			gpp("ok_corrupt", func(g *enrich.GPPPassword) { g.Decryptable = false }),
		}}, []string{"GPO / hit_local", "GPO / hit_priv", "GPO / hit_unlinked"},
			"La GPO « GPO » stocke dans Machine/Preferences/Groups/Groups.xml (Groups, élément « hit_local ») un mot de passe déchiffrable pour Administrator (built-in) (compte local, GPO appliquée, modifié le 2019-03-04 10:11:12)."},

		{"RMP-PROTO-013", enrich.Result{ScriptSecrets: []enrich.ScriptSecret{
			{Name: "NETLOGON : logon.bat:2", Location: "NETLOGON", File: "logon.bat", Line: 2, Kind: "net-use", UserName: `CORP\svc`,
				Excerpt: `net use H: \\srv\home ******** /user:CORP\svc`, Linked: true, PartEnabled: true, PrivilegedVia: []string{},
				Status: "compte du domaine, partage NETLOGON"},
			{Name: "Postes : Machine/Scripts/Startup/a.ps1:5", Location: "GPO", GPO: "Postes", File: "Machine/Scripts/Startup/a.ps1", Line: 5,
				Kind: "securestring", Excerpt: `ConvertTo-SecureString "********" -AsPlainText`, PrivilegedVia: []string{},
				Status: "compte non nommé, GPO non liée"},
		}}, []string{"NETLOGON : logon.bat:2", "Postes : Machine/Scripts/Startup/a.ps1:5"},
			`Le partage NETLOGON contient dans logon.bat, ligne 2, un mot de passe en clair (net-use, compte CORP\svc ; compte du domaine, partage NETLOGON) : net use H: \\srv\home ******** /user:CORP\svc`},

		{"RMP-PROTO-014", rights(
			ur("hit_dc", func(u *enrich.GPOUserRight) {}),
			ur("ok_t0only", func(u *enrich.GPOUserRight) { u.OutsideTier0 = []string{} }),
			ur("ok_members", func(u *enrich.GPOUserRight) { u.Tier0Hosts, u.DomainControllers, u.OtherHostsCount = []string{}, 0, 3 }),
			ur("ok_logon", func(u *enrich.GPOUserRight) { u.Dangerous, u.LogonRight = false, true }),
		), []string{"GPO / hit_dc"}, "La GPO « GPO » accorde SeDebugPrivilege (« Déboguer des programmes ») à alice, hors Tier 0, sur DC01$ (1 DC)."},
		{"RMP-PROTO-015", rights(
			ur("hit_open", func(u *enrich.GPOUserRight) {
				u.OpenToAll, u.OtherHostsCount, u.OtherHosts = []string{"Domain Users"}, 2, []string{"PC01$", "SRV-APP$"}
			}),
			ur("ok_dconly", func(u *enrich.GPOUserRight) { u.OpenToAll = []string{"Domain Users"} }),
			ur("ok_closed", func(u *enrich.GPOUserRight) { u.OtherHostsCount = 2 }),
		), []string{"GPO / hit_open"}, "à Domain Users sur 2 ordinateur(s) hors Tier 0 (PC01$, SRV-APP$)"},
		{"RMP-PROTO-016", rights(
			ur("hit_svc", func(u *enrich.GPOUserRight) {
				u.Right, u.RightLabel, u.Dangerous, u.LogonRight = "SeServiceLogonRight", "Ouvrir une session en tant que service", false, true
				u.Tier0Domain, u.OtherHostsCount, u.OtherHosts = []string{"Domain Admins"}, 1, []string{"SRV-APP$"}
			}),
			ur("ok_t0hosts", func(u *enrich.GPOUserRight) {
				u.Dangerous, u.LogonRight, u.Tier0Domain = false, true, []string{"Domain Admins"}
			}),
			ur("ok_priv", func(u *enrich.GPOUserRight) { u.Tier0Domain, u.OtherHostsCount = []string{"Domain Admins"}, 1 }),
		), []string{"GPO / hit_svc"}, "accorde SeServiceLogonRight (« Ouvrir une session en tant que service ») aux principaux Tier 0 Domain Admins sur 1 ordinateur(s) hors Tier 0 (SRV-APP$)."},

		{"RMP-PROTO-017", localGroups(
			lg("hit_dc"),
			lg("ok_t0only", func(g *enrich.GPOLocalGroup) { g.OutsideTier0 = []string{} }),
			lg("ok_remote", func(g *enrich.GPOLocalGroup) { g.Role, g.Group = "remote", "Remote Desktop Users" }),
			lg("ok_members", func(g *enrich.GPOLocalGroup) { g.Tier0Hosts, g.DomainControllers, g.OtherHostsCount = []string{}, 0, 2 }),
		), []string{"GPO / hit_dc"}, "La GPO « GPO » ajoute alice, hors Tier 0, au groupe Administrators (groupes restreints) sur DC01$ (1 DC)."},
		{"RMP-PROTO-018", localGroups(
			lg("hit_rdp", func(g *enrich.GPOLocalGroup) {
				g.Role, g.Group, g.OpenToAll, g.OtherHostsCount, g.OtherHosts = "remote", "Remote Desktop Users", []string{"Domain Users"}, 1, []string{"PC01$"}
			}),
			lg("ok_dconly", func(g *enrich.GPOLocalGroup) { g.OpenToAll = []string{"Domain Users"} }),
			lg("ok_closed", func(g *enrich.GPOLocalGroup) { g.OtherHostsCount = 3 }),
		), []string{"GPO / hit_rdp"}, "ajoute Domain Users au groupe Remote Desktop Users (groupes restreints) sur 1 ordinateur(s) hors Tier 0 (PC01$)."},
		{"RMP-PROTO-019", localGroups(
			lg("hit_ws", func(g *enrich.GPOLocalGroup) {
				g.SourceLabel, g.OtherHostsCount, g.OtherHosts = "préférences", 2, []string{"PC01$", "PC02$"}
			}),
			lg("ok_dc", func(g *enrich.GPOLocalGroup) {}),
			lg("ok_noT0", func(g *enrich.GPOLocalGroup) { g.Tier0Domain, g.OtherHostsCount = []string{}, 2 }),
		), []string{"GPO / hit_ws"}, "ajoute les principaux Tier 0 Domain Admins au groupe Administrators (préférences) sur 2 ordinateur(s) hors Tier 0 (PC01$, PC02$)."},
		{"RMP-PROTO-020", localGroups(
			lg("hit_t1", func(g *enrich.GPOLocalGroup) {
				g.BelowTier1, g.Tier1HostsCount, g.Tier1Hosts = []string{"Helpdesk T2"}, 1, []string{"SRV-T1$"}
			}),
			lg("ok_t1admins", func(g *enrich.GPOLocalGroup) { g.Tier1HostsCount, g.Tier1Hosts = 1, []string{"SRV-T1$"} }),
			lg("ok_remote", func(g *enrich.GPOLocalGroup) {
				g.Role, g.BelowTier1, g.Tier1HostsCount = "remote", []string{"Helpdesk T2"}, 1
			}),
			lg("ok_t2hosts", func(g *enrich.GPOLocalGroup) { g.BelowTier1 = []string{"Helpdesk T2"} }),
		), []string{"GPO / hit_t1"}, "ajoute Helpdesk T2, ni Tier 0 ni Tier 1, au groupe Administrators (groupes restreints) de 1 ordinateur(s) Tier 1 (SRV-T1$)."},

		{"RMP-PROTO-021", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.LDAPSigning, h.LDAPSigningRequired, h.LDAPSigningOrigin = 1, false, "registre du DC (non configuré : défaut de Windows)"
			}),
			dch("DC02$"),
		), []string{"DC01$"}, "Le contrôleur de domaine DC01$ n'exige pas la signature LDAP (LDAPServerIntegrity = 1, source : registre du DC (non configuré : défaut de Windows))."},
		{"RMP-PROTO-022", dcs(
			dch("DC01$", func(h *enrich.DCHardening) { h.ChannelBinding, h.ChannelBindingAlways = 1, false }),
			dch("DC02$"),
		), []string{"DC01$"}, "n'exige pas toujours la liaison de canal LDAP (LdapEnforceChannelBinding = 1, source : registre du DC)."},
		{"RMP-PROTO-023", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.LmCompatibilityLevel, h.NTLMv1Accepted, h.LMAccepted, h.LmCompatibilityOrigin = 2, true, true, "GPO « Weak »"
			}),
			dch("DC02$", func(h *enrich.DCHardening) { h.LmCompatibilityLevel, h.NTLMv1Accepted = 3, true }),
			dch("DC03$"),
		), []string{"DC01$", "DC02$"}, "Le contrôleur de domaine DC01$ accepte NTLMv1 et LM (LmCompatibilityLevel = 2, source : GPO « Weak »)."},
		{"RMP-PROTO-024", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.SpoolerStart, h.SpoolerStartLabel, h.SpoolerState, h.SpoolerActive = 2, "automatique", "running", true
			}),
			dch("DC02$"),
		), []string{"DC01$"}, "Le Spouleur est actif sur le contrôleur de domaine DC01$ (état : running, démarrage : automatique, source : registre du DC)."},
		{"RMP-PROTO-025", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.SMBSigningRequired, h.SMBSigningOrigin = false, "GPO « Default Domain Controllers Policy »"
			}),
			dch("DC02$"),
		), []string{"DC01$"}, "n'exige pas la signature SMB (source : GPO « Default Domain Controllers Policy »)."},

		{"RMP-PROTO-026", hosts(
			hh("PC01$", func(h *enrich.HostHardening) {
				h.LmCompatibilityLevel, h.SendsNTLMv1, h.SendsLM, h.LmCompatibilityOrigin = 1, true, true, "GPO « Legacy »"
			}),
			hh("SRV01$", func(h *enrich.HostHardening) { h.LmCompatibilityLevel, h.SendsNTLMv1 = 2, true }),
			hh("DC01$", func(h *enrich.HostHardening) { h.LmCompatibilityLevel, h.SendsNTLMv1 = 2, true }), // RMP-PROTO-023
			hh("PC02$", func(h *enrich.HostHardening) { h.LmCompatibilityLevel = 3 }),
		), []string{"PC01$", "SRV01$"}, "PC01$ (poste de travail) envoie des réponses NTLMv1 et LM (LmCompatibilityLevel = 1, source : GPO « Legacy »)."},
		{"RMP-PROTO-027", hosts(
			hh("DC01$", func(h *enrich.HostHardening) {
				h.NoLMHash, h.StoresLMHash, h.NoLMHashOrigin = 0, true, "registre du DC"
			}),
			hh("PC01$"),
		), []string{"DC01$"}, "DC01$ (contrôleur de domaine) conserve le hachage LM des mots de passe (NoLMHash = 0, source : registre du DC)."},
		{"RMP-PROTO-028", hosts(
			hh("SRV01$", func(h *enrich.HostHardening) {
				h.NTLMMinClientSec, h.NTLMMinServerSec, h.NTLMSessionSecure = 536870912, 536870912, false
				h.NTLMMinClientSecOrigin, h.NTLMMinServerSecOrigin = "défaut de Windows (aucune GPO ne le configure)", "défaut de Windows (aucune GPO ne le configure)"
				h.NTLMSessionGaps = []string{"client : sécurité de session NTLMv2 non exigée", "serveur : sécurité de session NTLMv2 non exigée"}
			}),
			hh("PC01$"),
		), []string{"SRV01$"}, "SRV01$ (serveur membre) : client : sécurité de session NTLMv2 non exigée ; serveur : sécurité de session NTLMv2 non exigée (NTLMMinClientSec = 536870912, source : défaut de Windows (aucune GPO ne le configure)"},
		{"RMP-PROTO-029", hosts(
			hh("DC01$", func(h *enrich.HostHardening) {
				h.AuditNTLMInDomain, h.NTLMAudited, h.AuditNTLMInDomainOrigin = 0, false, "registre du DC"
				h.AuditReceivingNTLMOrigin = "registre du DC"
			}),
			hh("DC02$"),
			hh("PC01$"), // pas un DC
		), []string{"DC01$"}, "Le contrôleur de domaine DC01$ n'audite pas NTLM (AuditNTLMInDomain = 0, source : registre du DC ; AuditReceivingNTLMTraffic = 0, source : registre du DC)."},

		{"RMP-PROTO-030", hosts(
			hh("DC01$", func(h *enrich.HostHardening) {
				h.RunAsPPL, h.LSAProtected, h.LSAProtectionState, h.RunAsPPLOrigin = -1, false, enrich.StateNotConfigured, "registre du DC (non configuré)"
				h.LSAProtectionLabel = "non configurée (désactivée)"
			}),
			hh("SRV-CA$", func(h *enrich.HostHardening) {
				h.Tier, h.RunAsPPL, h.LSAProtected, h.LSAProtectionState, h.LSAProtectionLabel = "tier0", 0, false, enrich.StateDisabled, "désactivée (RunAsPPL = 0)"
			}),
			hh("DC02$"),
			hh("SRV01$", func(h *enrich.HostHardening) { h.RunAsPPL, h.LSAProtected = -1, false }), // hors Tier 0 : RMP-PROTO-031
		), []string{"DC01$", "SRV-CA$"}, "DC01$ (contrôleur de domaine, tier0) : protection de LSA non configurée (désactivée) (source : registre du DC (non configuré))."},
		{"RMP-PROTO-031", hosts(
			hh("SRV01$", func(h *enrich.HostHardening) {
				h.Tier, h.RunAsPPL, h.LSAProtected, h.LSAProtectionState, h.RunAsPPLOrigin = "tier1", -1, false, enrich.StateNotConfigured, "aucune GPO ne le configure"
				h.LSAProtectionLabel = "non configurée (désactivée)"
			}),
			hh("PC01$", func(h *enrich.HostHardening) {
				h.RunAsPPL, h.LSAProtected, h.LSAProtectionState = -1, false, enrich.StateDefaultClient
			}),
			hh("PC02$", func(h *enrich.HostHardening) {
				h.RunAsPPL, h.LSAProtected, h.LSAProtectionState, h.LSAProtectionLabel = 0, false, enrich.StateDisabled, "désactivée (RunAsPPL = 0)"
				h.RunAsPPLOrigin = "GPO « Legacy »"
			}),
			hh("SRV-T0$", func(h *enrich.HostHardening) { h.Tier, h.LSAProtected = "tier0", false }), // RMP-PROTO-030
			hh("DC01$", func(h *enrich.HostHardening) { h.LSAProtected = false }),
		), []string{"PC02$", "SRV01$"}, "PC02$ (poste de travail) : protection de LSA désactivée (RunAsPPL = 0) (source : GPO « Legacy »)."},
		{"RMP-PROTO-032", hosts(
			hh("SRV01$", func(h *enrich.HostHardening) {
				h.LsaCfgFlags, h.CredentialGuardState, h.CredentialGuardEnabled, h.LsaCfgFlagsOrigin = -1, enrich.StateNotConfigured, false, "aucune GPO ne le configure"
				h.CredentialGuardLabel = "non configuré (inactif sur ce système)"
			}),
			hh("PC01$", func(h *enrich.HostHardening) {
				h.LsaCfgFlags, h.CredentialGuardState, h.CredentialGuardEnabled = 0, enrich.StateDisabled, false
				h.CredentialGuardLabel, h.LsaCfgFlagsOrigin = "désactivé par GPO", "GPO « Legacy VPN »"
			}),
			hh("PC02$", func(h *enrich.HostHardening) { h.CredentialGuardState = enrich.StateDefault }),
			hh("DC01$"),
		), []string{"PC01$", "SRV01$"}, "PC01$ (poste de travail, Windows 11 Entreprise) : Credential Guard désactivé par GPO (LsaCfgFlags : GPO « Legacy VPN »)."},

		{"RMP-PKI-027", accounts(
			acct("hit_weak", func(a *enrich.Account) { a.WeakCertMappings = []string{"X509:<S>CN=x"} }),
			acct("ok_disabled", func(a *enrich.Account) { a.Enabled, a.WeakCertMappings = false, []string{"X509:<S>CN=y"} }),
			acct("ok_none"),
		), []string{"hit_weak"}, "X509:<S>CN=x"},
		{"RMP-ACL-025", enrich.Result{KDSRootKeys: []enrich.KDSRootKey{
			{Name: "HitKey", ForeignPrincipals: []string{"CORP\\helpdesk"}},
			{Name: "OkKey", ForeignPrincipals: []string{}},
		}}, []string{"HitKey"}, "helpdesk"},
		{"RMP-PROTO-038", enrich.Result{DirectorySettings: []enrich.DirectorySettings{
			{Name: "hit.local", DSHeuristics: "0000002", Issues: []string{"anonyme"}},
			{Name: "ok.local", Issues: []string{}},
		}}, []string{"hit.local"}, "anonyme"},
		{"RMP-PROTO-039", hosts(
			hh("HIT$", func(h *enrich.HostHardening) { h.SMB1Enabled, h.SMB1Label = true, "SMBv1 activé" }),
			hh("OK$"),
		), []string{"HIT$"}, "SMBv1 activé"},
		{"RMP-PROTO-040", hosts(
			hh("HIT$", func(h *enrich.HostHardening) { h.WDigestEnabled, h.WDigestLabel = true, "WDigest actif" }),
			hh("OK$"),
		), []string{"HIT$"}, "WDigest actif"},
		{"RMP-PKI-026", enrich.Result{Templates: []enrich.Template{
			v1("HitWeb"),
			v1("OkV2", func(t *enrich.Template) { t.SchemaVersion = 2 }),
			v1("OkAuthEKU", func(t *enrich.Template) { t.EffectiveEKUs = []string{model.EKUClientAuth} }),
			v1("OkNoEKU", func(t *enrich.Template) { t.EffectiveEKUs = []string{} }),
			v1("OkBuiltFromAD", func(t *enrich.Template) { t.CertificateNameFlag = 0 }),
			v1("OkApproval", func(t *enrich.Template) { t.EnrollmentFlag = 0x2 }),
			v1("OkUnpublished", func(t *enrich.Template) { t.Published = false }),
			v1("OkAdmins", func(t *enrich.Template) { t.EnrollmentRights = []enrich.TrusteeRights{} }),
		}}, []string{"HitWeb"}, "ESC15"},

		{"RMP-PKI-002", enrich.Result{Templates: []enrich.Template{
			tpl("HitAny", func(t *enrich.Template) { t.AnyPurpose, t.EffectiveEKUs = true, []string{model.EKUAnyPurpose} }),
			tpl("HitNoEKU", func(t *enrich.Template) { t.AnyPurpose, t.EffectiveEKUs = true, []string{} }),
			tpl("OkApproval", func(t *enrich.Template) { t.AnyPurpose, t.ManagerApproval = true, true }),
			tpl("OkAdmins", func(t *enrich.Template) { t.AnyPurpose, t.LowPrivEnrollers = true, []string{} }),
			tpl("OkClient"),
		}}, []string{"HitAny", "HitNoEKU"}, "inscription ouverte à Domain Users"},

		{"RMP-PKI-003", enrich.Result{Templates: []enrich.Template{
			tpl("HitAgent", func(t *enrich.Template) { t.EnrollmentAgent = true }),
			tpl("OkAgentSigned", func(t *enrich.Template) { t.EnrollmentAgent, t.RASignature = true, 1 }),
			tpl("OkAgentUnpublished", func(t *enrich.Template) { t.EnrollmentAgent, t.Published = true, false }),
			tpl("OkAgentRestricted", func(t *enrich.Template) { t.EnrollmentAgent, t.AgentRestricted = true, true }),
		}}, []string{"HitAgent"}, "agent d'inscription"},

		{"RMP-PKI-004", enrich.Result{Templates: []enrich.Template{
			tpl("HitWritable", func(t *enrich.Template) { t.LowPrivWriters, t.Published = []string{"Authenticated Users"}, false }),
			tpl("OkLocked"),
		}}, []string{"HitWritable"}, "(non publié) : modifiable par Authenticated Users"},

		{"RMP-PKI-005", enrich.Result{Templates: []enrich.Template{
			tpl("HitNoExt", func(t *enrich.Template) { t.NoSecurityExtension = true }),
			tpl("OkNoExtServer", func(t *enrich.Template) { t.NoSecurityExtension, t.AllowsAuthentication = true, false }),
			tpl("OkExt"),
		}}, []string{"HitNoExt"}, "sans extension de sécurité"},

		{"RMP-PKI-006", enrich.Result{Templates: []enrich.Template{
			tpl("HitLinked", func(t *enrich.Template) { t.LinkedGroups = []string{"Tier0-Admins"} }),
			tpl("OkLinkedApproval", func(t *enrich.Template) { t.LinkedGroups, t.ManagerApproval = []string{"Tier0-Admins"}, true }),
			tpl("OkPlain"),
		}}, []string{"HitLinked"}, "donne les droits de Tier0-Admins"},

		{"RMP-PKI-007", enrich.Result{Authorities: []enrich.Authority{
			{Name: "HIT-CA", DNSHostName: "ca1.corp.local", LowPrivWriters: []string{"Domain Users"}},
			{Name: "OK-CA", DNSHostName: "ca2.corp.local", LowPrivWriters: []string{}},
		}}, []string{"HIT-CA"}, "modifiable par Domain Users"},

		{"RMP-PKI-009", enrich.Result{Authorities: []enrich.Authority{
			ca("HIT-CA", func(a *enrich.Authority) { a.UserSpecifiedSAN = true }),
			ca("OK-PENDING", func(a *enrich.Authority) { a.UserSpecifiedSAN, a.AutoIssue = true, false }),
			ca("OK-CLOSED", func(a *enrich.Authority) { a.UserSpecifiedSAN, a.LowPrivEnrollers = true, []string{} }),
			ca("OK-UNREAD", func(a *enrich.Authority) { a.UserSpecifiedSAN, a.RegistryRead = true, false }),
			ca("OK-CA", func(*enrich.Authority) {}),
		}}, []string{"HIT-CA"}, "EDITF_ATTRIBUTESUBJECTALTNAME2 actif (CertificateAuthority_MicrosoftDefault.Policy), inscription ouverte à Authenticated Users"},
		{"RMP-PKI-010", enrich.Result{Authorities: []enrich.Authority{
			ca("HIT-MANAGER", func(a *enrich.Authority) { a.LowPrivManagers = []string{"PKI Ops"} }),
			ca("HIT-OFFICER", func(a *enrich.Authority) { a.LowPrivOfficers = []string{"Helpdesk"} }),
			ca("OK-CA", func(*enrich.Authority) {}),
		}}, []string{"HIT-MANAGER", "HIT-OFFICER"}, "ManageCA pour [PKI Ops], ManageCertificates pour []"},
		{"RMP-PKI-011", enrich.Result{Authorities: []enrich.Authority{
			ca("HIT-CA", func(a *enrich.Authority) { a.EnforceEncryptRequest = false }),
			ca("OK-CA", func(*enrich.Authority) {}),
			ca("OK-UNREAD", func(a *enrich.Authority) { a.EnforceEncryptRequest, a.RegistryRead = false, false }),
		}}, []string{"HIT-CA"}, "IF_ENFORCEENCRYPTICERTREQUEST absent"},
		{"RMP-PKI-012", enrich.Result{Authorities: []enrich.Authority{
			ca("HIT-CA", func(a *enrich.Authority) { a.SecurityExtensionDisabled = true }),
			ca("OK-PENDING", func(a *enrich.Authority) { a.SecurityExtensionDisabled, a.AutoIssue = true, false }),
			ca("OK-CA", func(*enrich.Authority) {}),
		}}, []string{"HIT-CA"}, "extension 1.3.6.1.4.1.311.25.2 désactivée"},

		{"RMP-PKI-013", webs(
			web("http://ca01.corp.local/certsrv/"),
			web("http://ca02.corp.local/certsrv/", func(w *enrich.WebEnrollment) { w.AuthSchemes, w.NTLMOffered = []string{"Basic"}, false }),
			web("http://ca03.corp.local/certsrv/", func(w *enrich.WebEnrollment) { w.Reachable, w.Status = false, 0 }),
			web("http://ca04.corp.local/certsrv/", func(w *enrich.WebEnrollment) { w.Status = 403 }),
			web("https://ca01.corp.local/certsrv/", https(model.EPANotRequired)),
		), []string{"http://ca01.corp.local/certsrv/"}, "http://ca01.corp.local/certsrv/ (inscription web de « CORP-CA ») accepte une authentification NTLM en HTTP (réponse 401, schémas : Negotiate, NTLM)."},
		{"RMP-PKI-014", webs(
			web("https://ca01.corp.local/certsrv/", https(model.EPANotRequired)),
			web("https://ca02.corp.local/certsrv/", https(model.EPARequired)),
			web("https://ca03.corp.local/certsrv/", https(model.EPAUnknown)),
			web("http://ca04.corp.local/certsrv/"),
		), []string{"https://ca01.corp.local/certsrv/"}, "https://ca01.corp.local/certsrv/ (inscription web de « CORP-CA ») n'exige pas la protection étendue : requête sans liaison de canal acceptée (statut 200)."},

		{"RMP-PKI-008", enrich.Result{Authorities: []enrich.Authority{
			{Name: "HIT-SHA1", CertificateSHA1: "AA", CertificateKeyAlgorithm: "RSA", CertificateKeyBits: 4096, CertificateSignature: "SHA1-RSA"},
			{Name: "HIT-1024", CertificateSHA1: "BB", CertificateKeyAlgorithm: "RSA", CertificateKeyBits: 1024, CertificateSignature: "SHA256-RSA"},
			{Name: "HIT-EXPIRED", CertificateSHA1: "CC", CertificateKeyAlgorithm: "RSA", CertificateKeyBits: 2048, CertificateSignature: "SHA256-RSA", CertificateExpired: true},
			{Name: "OK-ECDSA", CertificateSHA1: "DD", CertificateKeyAlgorithm: "ECDSA", CertificateKeyBits: 256, CertificateSignature: "ECDSA-SHA256"},
			{Name: "OK-RSA", CertificateSHA1: "EE", CertificateKeyAlgorithm: "RSA", CertificateKeyBits: 2048, CertificateSignature: "SHA256-RSA"},
			{Name: "OK-NOCERT"},
		}}, []string{"HIT-1024", "HIT-EXPIRED", "HIT-SHA1"}, "1024 bits"},

		{"RMP-ACL-001", accounts(
			acct("DC01$", dc, func(a *enrich.Account) { a.HasRBCD, a.RBCDPrincipals = true, []string{"EVIL$"} }),
			acct("hit_adm", priv, func(a *enrich.Account) { a.HasRBCD, a.RBCDPrincipals = true, []string{"WEB01$"} }),
			acct("ok_srv$", computer, func(a *enrich.Account) { a.HasRBCD, a.RBCDPrincipals = true, []string{"APP01$"} }),
		), []string{"DC01$", "hit_adm"}, "(contrôleur de domaine) : RBCD accordée à EVIL$"},

		{"RMP-ACL-002", enrich.Result{Users: users(
			acct("hit_adm", priv, func(a *enrich.Account) { a.KeyCredentials = 2 }),
			acct("ok_user", func(a *enrich.Account) { a.KeyCredentials = 1 }),
			acct("ok_adm", priv),
		)}, []string{"hit_adm"}, "2 identifiant(s) de clé"},

		{"RMP-PRIV-011", enrich.Result{ExternalTier0Members: []enrich.ForeignMember{
			foreign("hit_partner", func(m *enrich.ForeignMember) {
				m.Origin, m.MemberDomain, m.MemberKind = enrich.OriginExternal, "S-1-5-21-7-8-9", "unknown"
				m.Member, m.Name = "S-1-5-21-7-8-9-1105", "Domain Admins / S-1-5-21-7-8-9-1105"
			}),
		}}, []string{"Domain Admins / S-1-5-21-7-8-9-1105"}, "(domaine S-1-5-21-7-8-9) est membre du groupe Tier 0 Domain Admins"},
		{"RMP-PRIV-012", enrich.Result{ForestTier0Members: []enrich.ForeignMember{
			foreign(`EMEA\hit_adm`, func(m *enrich.ForeignMember) { m.HomePrivileged = true }),
			foreign(`CORP\ok_ea`, func(m *enrich.ForeignMember) {
				m.Group, m.Name, m.ForestAdmin, m.MemberKind = "Administrators", `Administrators / CORP\ok_ea`, true, "group"
			}),
		}}, []string{`Domain Admins / EMEA\hit_adm`}, `EMEA\hit_adm (user, domaine emea.corp.local) est membre du groupe Tier 0 Domain Admins`},
		{"RMP-PRIV-013", enrich.Result{ForestAdminGroups: []enrich.ForestAdminGroup{
			{Name: "hit_ea", SID: "S-1-5-21-1-2-3-519", RID: 519, Members: []string{"adm-a", "adm-b (désactivé)"}, Count: 2},
			{Name: "ok_sa", SID: "S-1-5-21-1-2-3-518", RID: 518, Members: []string{}},
		}}, []string{"hit_ea"}, "hit_ea contient 2 compte(s) en permanence : adm-a, adm-b (désactivé)"},
		{"RMP-ACL-021", paths(
			path("hit_emea", func(p *enrich.ControlPath) { p.SourceDomain, p.SourceForeignAdmin = "emea.corp.local", true }),
			path("ok_emea_user", func(p *enrich.ControlPath) { p.SourceDomain = "emea.corp.local" }),
		), []string{"hit_emea"}, "hit_emea (domaine emea.corp.local) atteint Domain Admins"},

		{"RMP-AUDIT-001", eventLogs(
			evlog("DC-SMALL$", func(e *enrich.DCEventLog) { e.SecLogSizeMB, e.SecLogSizeOrigin = 128, "service EventLog" }),
			evlog("DC-OK$", func(e *enrich.DCEventLog) { e.SecLogSizeMB = 2048 }),
			evlog("DC-UNKNOWN$", func(e *enrich.DCEventLog) { e.SecLogSizeMB = -1 }),
			evlog("DC-UNREAD$", func(e *enrich.DCEventLog) { e.SecLogSizeMB, e.RegistryRead = 1, false }),
		), []string{"DC-SMALL$"}, "DC-SMALL$ est limité à 128 Mo (service EventLog)"},
		{"RMP-AUDIT-002", eventLogs(
			evlog("DC-NOCMD$", func(e *enrich.DCEventLog) { e.CmdLineAudit = false }),
			evlog("DC-OK$", func(e *enrich.DCEventLog) {}),
			evlog("DC-UNREAD$", func(e *enrich.DCEventLog) { e.CmdLineAudit, e.RegistryRead = false, false }),
		), []string{"DC-NOCMD$"}, "DC-NOCMD$ n'inclut pas la ligne de commande"},
		{"RMP-AUDIT-003", eventLogs(
			evlog("DC-NOSB$", func(e *enrich.DCEventLog) { e.ScriptBlockLogging = false }),
			evlog("DC-OK$", func(e *enrich.DCEventLog) {}),
			evlog("DC-UNREAD$", func(e *enrich.DCEventLog) { e.ScriptBlockLogging, e.RegistryRead = false, false }),
		), []string{"DC-NOSB$"}, "DC-NOSB$ n'a pas la journalisation des blocs de script"},
		{"RMP-AUDIT-004", eventLogs(
			evlog("DC-NOWEF$", func(e *enrich.DCEventLog) { e.EventForwarding, e.Subscriptions = false, 0 }),
			evlog("DC-OK$", func(e *enrich.DCEventLog) {}),
			evlog("DC-UNREAD$", func(e *enrich.DCEventLog) { e.EventForwarding, e.RegistryRead = false, false }),
		), []string{"DC-NOWEF$"}, "DC-NOWEF$ n'a aucun abonnement"},
		{"RMP-AUDIT-005", saclChecks(
			sacl("corp.local", "domain_root", func(c *enrich.SACLCheck) { c.Missing = []string{"modification des permissions (WriteDacl)"} }),
			sacl("ok.local", "domain_root", func(c *enrich.SACLCheck) {}),
			sacl("unread.local", "domain_root", func(c *enrich.SACLCheck) { c.Readable, c.Missing = false, []string{"x"} }),
			sacl("AdminSDHolder", "adminsdholder", func(c *enrich.SACLCheck) { c.Missing = []string{"x"} }),
		), []string{"corp.local"}, "La SACL de corp.local n'audite pas : modification des permissions (WriteDacl)"},
		{"RMP-AUDIT-006", saclChecks(
			sacl("AdminSDHolder", "adminsdholder", func(c *enrich.SACLCheck) { c.Missing = []string{"changement de propriétaire (WriteOwner)"} }),
			sacl("Domain Admins", "group_domain_admins", func(c *enrich.SACLCheck) { c.Missing = []string{"x", "y"} }),
			sacl("krbtgt", "user_krbtgt", func(c *enrich.SACLCheck) {}),
			sacl("corp.local", "domain_root", func(c *enrich.SACLCheck) { c.Missing = []string{"x"} }),
			sacl("unread", "group_schema_admins", func(c *enrich.SACLCheck) { c.Readable, c.Missing = false, []string{"x"} }),
		), []string{"AdminSDHolder", "Domain Admins"}, "La SACL de AdminSDHolder n'audite pas : changement de propriétaire (WriteOwner)"},
		{"RMP-AUDIT-007", saclChecks(
			sacl("SubCA01", "ca", func(c *enrich.SACLCheck) { c.Missing = []string{"écriture de propriétés"} }),
			sacl("SubCA02", "ca", func(c *enrich.SACLCheck) {}),
			sacl("Domain Admins", "group_domain_admins", func(c *enrich.SACLCheck) { c.Missing = []string{"x"} }),
		), []string{"SubCA01"}, "La SACL de l'objet de l'autorité SubCA01 n'audite pas : écriture de propriétés"},
		{"RMP-HYB-001", hybrid(
			hyb("MSOL_a1b2", "sync", func(h *enrich.HybridAsset) { h.TierKnown = true }),
			hyb("MSOL_ok", "sync", func(h *enrich.HybridAsset) { h.TierKnown, h.InTier0 = true, true }),
			hyb("MSOL_unknown", "sync", func(h *enrich.HybridAsset) {}),
			hyb("AAD_off", "sync", func(h *enrich.HybridAsset) { h.TierKnown, h.Enabled = true, false }),
			hyb("AZUREADSSOACC$", "sso", func(h *enrich.HybridAsset) { h.TierKnown = true }),
		), []string{"MSOL_a1b2"}, "Le compte de synchronisation MSOL_a1b2 (CN=MSOL_a1b2,OU=Users) n'est pas rangé dans une UO Tier 0."},
		{"RMP-HYB-002", hybrid(
			hyb("AZUREADSSOACC$", "sso", func(h *enrich.HybridAsset) { h.PasswordAgeDays = 200 }),
			hyb("SSO-recent", "sso", func(h *enrich.HybridAsset) { h.PasswordAgeDays = 20 }),
			hyb("MSOL_old", "sync", func(h *enrich.HybridAsset) { h.PasswordAgeDays = 900 }),
		), []string{"AZUREADSSOACC$"}, "La clé de AZUREADSSOACC$ a 200 jour(s)"},
		{"RMP-HYB-003", hybrid(
			hyb("MSOL_srv", "sync", func(h *enrich.HybridAsset) { h.TierKnown, h.Host, h.HostFound = true, "AADC01", true }),
			hyb("MSOL_t0", "sync", func(h *enrich.HybridAsset) {
				h.TierKnown, h.Host, h.HostFound, h.HostInTier0 = true, "AADC02", true, true
			}),
			hyb("MSOL_nohost", "sync", func(h *enrich.HybridAsset) { h.TierKnown = true }),
			hyb("MSOL_gone", "sync", func(h *enrich.HybridAsset) { h.TierKnown, h.Host = true, "OLD01" }),
			hyb("MSOL_notier", "sync", func(h *enrich.HybridAsset) { h.Host, h.HostFound = "AADC03", true }),
		), []string{"MSOL_srv"}, "Le serveur AADC01, hôte du compte de synchronisation MSOL_srv, n'est pas dans une UO Tier 0."},
		{"RMP-HYB-004", hybrid(
			hyb("svc-adfs", "adfs", func(h *enrich.HybridAsset) { h.AccountKind, h.SPN = "user", "host/adfs.corp.local" }),
			hyb("gmsa-adfs$", "adfs", func(h *enrich.HybridAsset) { h.AccountKind, h.SPN = "msa", "host/adfs.corp.local" }),
			hyb("svc-off", "adfs", func(h *enrich.HybridAsset) { h.AccountKind, h.Enabled = "user", false }),
		), []string{"svc-adfs"}, "Le compte svc-adfs porte le SPN host/adfs.corp.local (service AD FS) et n'est pas un gMSA."},
		{"RMP-ACL-022", attackPaths(
			path("hit_rbcd", func(p *enrich.ControlPath) { p.Techniques, p.ViaKerberos = []string{"rbcd"}, true }),
			path("ok_conditional", func(p *enrich.ControlPath) {
				p.Techniques, p.ViaKerberos, p.Conditional = []string{"constrained"}, true, true
			}),
			path("ok_adcs", func(p *enrich.ControlPath) { p.Techniques, p.ViaADCS = []string{"adcs"}, true }),
			path("ok_foreign", func(p *enrich.ControlPath) {
				p.Techniques, p.ViaKerberos, p.SourceDomain, p.SourceForeignAdmin = []string{"rbcd"}, true, "emea.corp.local", true
			}),
		), []string{"hit_rbcd"}, "hit_rbcd (group) atteint Domain Admins en 1 pas"},
		{"RMP-ACL-023", attackPaths(
			path("hit_esc", func(p *enrich.ControlPath) { p.Techniques, p.ViaADCS = []string{"adcs"}, true }),
			path("ok_mixed", func(p *enrich.ControlPath) {
				p.Techniques, p.ViaADCS, p.ViaKerberos = []string{"adcs", "rbcd"}, true, true
			}),
			path("ok_conditional", func(p *enrich.ControlPath) { p.Techniques, p.ViaADCS, p.Conditional = []string{"adcs"}, true, true }),
		), []string{"hit_esc"}, "hit_esc (group) atteint Domain Admins en 1 pas"},
		{"RMP-ACL-024", attackPaths(
			path("hit_admin", func(p *enrich.ControlPath) { p.Techniques, p.ViaLocalAdmin = []string{"localadmin"}, true }),
			path("ok_conditional", func(p *enrich.ControlPath) {
				p.Techniques, p.ViaLocalAdmin, p.Conditional = []string{"localadmin"}, true, true
			}),
			path("ok_adcs", func(p *enrich.ControlPath) { p.Techniques, p.ViaADCS = []string{"adcs"}, true }),
		), []string{"hit_admin"}, "hit_admin (group) atteint Domain Admins en 1 pas"},
		{"RMP-ACL-003", paths(
			path("hit_helpdesk", func(p *enrich.ControlPath) {}),
			path("ok_dcsync", func(p *enrich.ControlPath) { p.DCSync = true }),
			path("ok_indirect", func(p *enrich.ControlPath) { p.Direct, p.Length = false, 2 }),
			path("ok_open", func(p *enrich.ControlPath) { p.OpenToAll = true }),
			path("ok_foreign", func(p *enrich.ControlPath) { p.SourceDomain, p.SourceForeignAdmin = "emea.corp.local", true }),
		), []string{"hit_helpdesk"}, "hit_helpdesk (group) atteint Domain Admins"},
		{"RMP-ACL-004", paths(
			path("hit_sync", func(p *enrich.ControlPath) { p.DCSync = true; p.Target = "corp.local" }),
			path("ok_direct", func(p *enrich.ControlPath) {}),
			path("ok_open", func(p *enrich.ControlPath) { p.DCSync, p.OpenToAll = true, true }),
		), []string{"hit_sync"}, "atteint corp.local"},
		{"RMP-ACL-005", paths(
			path("hit_chain", func(p *enrich.ControlPath) {
				p.Direct, p.Length = false, 2
				p.Steps = []string{"hit_chain : GenericAll sur svc", "svc : WriteDacl sur Domain Admins"}
			}),
			path("ok_direct", func(p *enrich.ControlPath) {}),
			path("ok_open", func(p *enrich.ControlPath) { p.Direct, p.Length, p.OpenToAll = false, 3, true }),
		), []string{"hit_chain"}, "GenericAll sur svc ; svc : WriteDacl"},
		{"RMP-ACL-006", paths(
			path("hit_everyone", func(p *enrich.ControlPath) { p.OpenToAll = true }),
			path("ok_direct", func(p *enrich.ControlPath) {}),
		), []string{"hit_everyone"}, "hit_everyone (group)"},

		{"RMP-KRB-012", enrich.Result{Domains: []enrich.Domain{
			domain(func(d *enrich.Domain) { d.Name, d.MaxTicketAgeHours = "hit-ticket.local", 24 }),
			domain(func(d *enrich.Domain) { d.Name, d.MaxRenewAgeDays = "hit-renew.local", 0 }),
			domain(func(d *enrich.Domain) { d.Name, d.MaxServiceAgeMinutes = "hit-service.local", 720 }),
			domain(func(d *enrich.Domain) {
				d.Name, d.MaxTicketAgeHours, d.MaxServiceAgeMinutes = "ok-strict.local", 4, 240
			}),
			domain(),
		}}, []string{"hit-renew.local", "hit-service.local", "hit-ticket.local"}, "TGT 10 h, ticket de service 600 min, renouvellement illimité (source : GPO « Default Domain Policy »)."},
		{"RMP-PROTO-035", enrich.Result{Domains: []enrich.Domain{
			domain(func(d *enrich.Domain) {
				d.Name, d.RecycleBinKnown, d.RecycleBinAvailable = "hit.local", true, true
			}),
			domain(func(d *enrich.Domain) {
				d.Name, d.RecycleBinKnown, d.RecycleBinAvailable, d.RecycleBinEnabled = "ok-enabled.local", true, true, true
			}),
			domain(func(d *enrich.Domain) { d.Name, d.RecycleBinKnown = "ok-too-old.local", true }),
			domain(func(d *enrich.Domain) { d.Name = "ok-unknown.local" }),
		}}, []string{"hit.local"}, "n'est activée dans aucun périmètre"},
		{"RMP-PROTO-034", enrich.Result{AuditPolicy: []enrich.AuditPolicy{
			{Name: "DC01$", Role: enrich.AuditRoleDC, Evaluated: true, Checked: 13, Missing: []string{"Ouverture de session : exigé réussite et échec, effectif réussite (GPO « DC Audit »)"}},
			{Name: "DC02$", Role: enrich.AuditRoleDC, Evaluated: true, Checked: 13, Missing: []string{}},
			{Name: "CA01$", Role: enrich.AuditRoleCA, Evaluated: true, Checked: 7, Missing: []string{"Services de certification : exigé réussite et échec, effectif aucun audit (aucune GPO ne la définit)"}},
		}}, []string{"DC01$"}, "Ouverture de session : exigé réussite et échec, effectif réussite"},
		{"RMP-PKI-025", enrich.Result{AuditPolicy: []enrich.AuditPolicy{
			{Name: "DC01$", Role: enrich.AuditRoleDC, Evaluated: true, Checked: 13, Missing: []string{"Ouverture de session : x"}},
			{Name: "CA01$", Role: enrich.AuditRoleCA, Evaluated: true, Checked: 7, Missing: []string{"Services de certification : exigé réussite et échec, effectif aucun audit (aucune GPO ne la définit)"}},
			{Name: "CA02$", Role: enrich.AuditRoleCA, Evaluated: true, Checked: 7, Missing: []string{}},
		}}, []string{"CA01$"}, "Services de certification : exigé réussite et échec"},
		{"RMP-KRB-011", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.KDCArmorLevel, h.KDCArmorLabel, h.KDCArmorSupported = 0, "non pris en charge", false
				h.KDCArmorOrigin = "registre du DC (non configuré : défaut de Windows)"
			}),
			dch("DC02$"),
		), []string{"DC01$"}, "ne prend pas en charge le blindage Kerberos (niveau 0 : non pris en charge, source : registre du DC (non configuré : défaut de Windows))."},

		{"RMP-PKI-023", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.StrongMapping, h.StrongMappingEnforced, h.WindowsVersion = enrich.StrongMappingCompatibility, false, "20348.3300"
				h.StrongMappingReason = "StrongCertificateBindingEnforcement = 1 (mode compatibilité), build 20348.3300 (source : registre du DC)"
			}),
			dch("DC02$", func(h *enrich.DCHardening) {
				h.StrongMapping, h.StrongMappingEnforced = enrich.StrongMappingDisabled, false
			}),
			dch("DC03$", func(h *enrich.DCHardening) {
				h.StrongMapping, h.StrongMappingEnforced = enrich.StrongMappingUnknown, false
			}),
			dch("DC04$"),
		), []string{"DC01$", "DC02$"}, "Le contrôleur de domaine DC01$ n'applique pas le mappage fort des certificats (mode compatibilité : StrongCertificateBindingEnforcement = 1 (mode compatibilité), build 20348.3300 (source : registre du DC))."},
		{"RMP-PROTO-046", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.PatchStatus, h.WindowsVersion, h.PatchRequired, h.PatchTableDate = enrich.PatchOutdated, "20348.587", "20348.6016", "2026-12-30"
				h.MissingCVEs = []string{"CVE-2024-49112", "CVE-2026-41089"}
			}),
			dch("DC02$", func(h *enrich.DCHardening) { h.PatchStatus, h.MissingCVEs = enrich.PatchCurrent, []string{} }),
			dch("DC03$", func(h *enrich.DCHardening) { h.PatchStatus, h.MissingCVEs = enrich.PatchUnknown, []string{} }),
		), []string{"DC01$"}, "Le contrôleur de domaine DC01$ (build 20348.587) est en retard sur 2 CVE de la table du 2026-12-30 (CVE-2024-49112, CVE-2026-41089) : révision minimale 20348.6016."},
		{"RMP-PKI-024", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.SchannelMapping, h.SchannelUPNMapping, h.SchannelMappingOrigin = 0x1F, true, "GPO « Legacy »"
				h.SchannelMappingLabel = "0x1F (sujet/émetteur, émetteur, UPN, S4U2Self, S4U2Self explicite)"
			}),
			dch("DC02$"),
		), []string{"DC01$"}, "(CertificateMappingMethods = 0x1F (sujet/émetteur, émetteur, UPN, S4U2Self, S4U2Self explicite), source : GPO « Legacy »)."},
		{"RMP-PROTO-033", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.CoercionExposed = []string{`MS-EFSR (\pipe\lsarpc)`, `MS-DFSNM (\pipe\netdfs)`}
			}),
			dch("DC02$", func(h *enrich.DCHardening) { h.CoercionUntested = []string{`MS-EFSR (\pipe\efsrpc) : délai`} }),
			dch("DC03$", func(h *enrich.DCHardening) { h.CoercionProbed = false }),
		), []string{"DC01$"}, `sur MS-EFSR (\pipe\lsarpc), MS-DFSNM (\pipe\netdfs).`},

		{"RMP-PROTO-036", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.SMBEncryptionRequired, h.SMBEncryptionOrigin = false, "registre du DC (non configuré : défaut de Windows)"
				h.SMBEncryptionLabel = "chiffrement non exigé (EncryptData = 0)"
			}),
			dch("DC02$", func(h *enrich.DCHardening) {
				h.SMBEncryptionRequired, h.SMBEncryptionOrigin = false, "registre du DC"
				h.SMBEncryptionLabel = "chiffrement exigé mais clients sans chiffrement acceptés (RejectUnencryptedAccess = 0, source : registre du DC)"
			}),
			dch("DC03$", func(h *enrich.DCHardening) { h.RegistryRead, h.SMBEncryptionRequired = false, false }),
			dch("DC04$"),
		), []string{"DC01$", "DC02$"}, "Le contrôleur de domaine DC01$ : chiffrement non exigé (EncryptData = 0) (source : registre du DC (non configuré : défaut de Windows))."},
		{"RMP-PROTO-037", dcs(
			dch("DC01$", func(h *enrich.DCHardening) {
				h.WindowsVersion, h.SMBClientEncryptionSupported, h.SMBClientEncryptionRequired = "26100.4000", true, false
				h.SMBClientEncryptionOrigin = "registre du DC (non configuré : défaut de Windows)"
			}),
			dch("DC02$", func(h *enrich.DCHardening) {
				h.SMBClientEncryptionSupported, h.SMBClientEncryptionRequired = false, false
			}),
			dch("DC03$"),
		), []string{"DC01$"}, "Le client SMB du contrôleur de domaine DC01$ (build 26100.4000) n'exige pas le chiffrement (source : registre du DC (non configuré : défaut de Windows))."},

		{"RMP-PKI-015", enrich.Result{CRLs: []enrich.CRL{
			crl("HIT-EXPIRED", func(c *enrich.CRL) { c.Expired, c.HoursRemaining = true, -5 }),
			crl("HIT-OVERDUE", func(c *enrich.CRL) { c.PublishOverdue = true }),
			crl("HIT-ROOT48", func(c *enrich.CRL) { c.HasNextPublish, c.NextPublish, c.HoursRemaining = false, "", 30 }),
			crl("OK-ROOT", func(c *enrich.CRL) { c.HasNextPublish, c.NextPublish, c.HoursRemaining = false, "", 2000 }),
			crl("OK-SOON-PLANNED", func(c *enrich.CRL) { c.HoursRemaining = 20 }),
			crl("OK-DELTA", func(c *enrich.CRL) { c.Kind, c.Expired, c.HoursRemaining = "delta", true, -1 }),
			crl("OK-OLD-KEY", func(c *enrich.CRL) { c.IssuerActive, c.Expired, c.HoursRemaining = false, true, -900 }),
			crl("OK-UNPARSED", func(c *enrich.CRL) { c.Parsed, c.IssuerActive, c.Expired = false, false, true }),
		}}, []string{"HIT-EXPIRED", "HIT-OVERDUE", "HIT-ROOT48"},
			"CRL de « CN=HIT-EXPIRED » (ldap : ldap:///CN=HIT-EXPIRED,CN=CA01,CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local) : prochaine mise à jour 2026-12-18 07:00 UTC, expirée (-5 h)."},
		{"RMP-PKI-016", enrich.Result{PKIEndpoints: []enrich.PKIEndpoint{
			endpoint("http://pki/down.crl", "cdp", func(e *enrich.PKIEndpoint) { e.ContentOK, e.Problem = false, "injoignable : délai dépassé" }),
			endpoint("http://pki/old.crl", "cdp", func(e *enrich.PKIEndpoint) {
				e.OlderThanLDAP, e.Problem = true, "CRL n° 1A, plus ancienne que celle de l'annuaire (n° 1F)"
			}),
			endpoint("http://pki/ok.crl", "cdp", nil),
			endpoint("http://pki/bad.crt", "aia", func(e *enrich.PKIEndpoint) { e.ContentOK = false }),
		}}, []string{"http://pki/down.crl", "http://pki/old.crl"},
			"http://pki/down.crl (CRL de base de « CORP-CA », registre de CORP-CA) : injoignable : délai dépassé."},
		{"RMP-PKI-017", enrich.Result{PKIEndpoints: []enrich.PKIEndpoint{
			endpoint("http://pki/bad.crt", "aia", func(e *enrich.PKIEndpoint) {
				e.ContentOK, e.Problem = false, "sert le certificat AA, pas celui de l'autorité"
			}),
			endpoint("http://pki/ok.crt", "aia", nil),
			endpoint("http://pki/down.crl", "cdp", func(e *enrich.PKIEndpoint) { e.ContentOK = false }),
		}}, []string{"http://pki/bad.crt"}, "sert le certificat AA, pas celui de l'autorité."},
		{"RMP-PKI-022", enrich.Result{PKIEndpoints: []enrich.PKIEndpoint{
			endpoint("http://pki/ocsp-err", "ocsp", func(e *enrich.PKIEndpoint) { e.ContentOK, e.Problem = false, "réponse OCSP « unauthorized »" }),
			endpoint("http://pki/ocsp-soon", "ocsp", func(e *enrich.PKIEndpoint) {
				e.SignerSubject, e.SignerNotAfter, e.SignerDaysRemaining = "CN=OCSP", "2026-12-20 00:00 UTC", 2
			}),
			endpoint("http://pki/ocsp-ok", "ocsp", func(e *enrich.PKIEndpoint) {
				e.SignerSubject, e.SignerNotAfter, e.SignerDaysRemaining = "CN=OCSP", "2027-01-20 00:00 UTC", 33
			}),
			endpoint("http://pki/ocsp-nosigner", "ocsp", nil),
		}}, []string{"http://pki/ocsp-err", "http://pki/ocsp-soon"}, "réponse OCSP « unauthorized »."},
		{"RMP-PKI-018", enrich.Result{NTAuthCertificates: []enrich.NTAuthCertificate{
			ntauth("CN=CORP-CA", "autorité d'entreprise CORP-CA", false),
			ntauth("CN=OLD-CA", "autorité d'entreprise OLD-CA", true),
			ntauth("CN=ROGUE-CA", "autorité inconnue de l'annuaire", false),
			ntauth("CN=CORP-ROOT", "autorité racine ou AIA de l'annuaire, sans service d'inscription", false),
		}}, []string{"CN=CORP-ROOT", "CN=OLD-CA", "CN=ROGUE-CA"}, "CN=CORP-ROOT (SHA1 AA11, expire le 2030-01-01 00:00 UTC) : autorité racine ou AIA de l'annuaire, sans service d'inscription."},
		{"RMP-PKI-019", enrich.Result{Authorities: []enrich.Authority{
			ca("HIT-CA", func(a *enrich.Authority) { a.RegistryExtended = true }),
			ca("OK-SEPARATED", func(a *enrich.Authority) { a.RegistryExtended, a.RoleSeparation = true, true }),
			ca("OK-OLD-SNAPSHOT", func(*enrich.Authority) {}),
			ca("OK-NOREG", func(a *enrich.Authority) { a.RegistryRead, a.RegistryExtended = false, true }),
		}}, []string{"HIT-CA"}, "Autorité « HIT-CA » (hit-ca.corp.local) : RoleSeparationEnabled absent ou à 0."},
		{"RMP-PKI-020", enrich.Result{Authorities: []enrich.Authority{
			ca("HIT-CA", func(a *enrich.Authority) {
				a.RegistryExtended, a.AuditFilter = true, 0
				a.AuditMissing = []string{"démarrage et arrêt du service", "modification de la configuration"}
			}),
			ca("OK-CA", func(a *enrich.Authority) { a.RegistryExtended, a.AuditFilter, a.AuditMissing = true, 127, []string{} }),
			ca("OK-OLD-SNAPSHOT", func(*enrich.Authority) {}),
		}}, []string{"HIT-CA"}, "AuditFilter = 0, non audité : démarrage et arrêt du service, modification de la configuration."},
		{"RMP-PRIV-015", enrich.Result{Users: emergencyUsers()}, []string{"hit_rid500", "hit_used", "hit_weak"},
			"hit_rid500 (compte de secours, RID 500) : délégation possible."},

		{"RMP-TIER-001", enrich.Result{Users: append(users(
			acct("hit_adm", priv),
			acct("hit_svc", priv, withSPN),
			acct("ok_pu", priv, func(a *enrich.Account) { a.ProtectedUsers = true }),
			acct("ok_rid500", priv, func(a *enrich.Account) { a.RID = 500 }),
			acct("ok_krbtgt", priv, disabled, func(a *enrich.Account) { a.RID = 502 }),
			acct("ok_disabled", priv, disabled),
			acct("ok_user"),
			msa(acct("ok_gmsa", priv)),
		), emergencyUser("ok_breakglass"))}, []string{"hit_adm", "hit_svc"}, "hit_adm : Tier 0 via Domain Admins, hors Protected Users."},
		{"RMP-TIER-002", enrich.Result{Users: append(tier2Users(), emergencyUser("ok_breakglass"))}, []string{"hit_audit", "hit_long", "hit_nosilo", "hit_nouser", "hit_open"},
			"hit_audit : silo « Silo-T0 » (silo en audit), stratégie « Pol-T0 », TGT de 120 min (stratégie « Pol-T0 »)."},

		{"RMP-PROTO-001", enrich.Result{Domains: []enrich.Domain{domain(func(d *enrich.Domain) { d.MachineAccountQuota = 10 })}},
			[]string{"corp.local"}, "= 10"},
		{"RMP-PROTO-002", enrich.Result{Domains: []enrich.Domain{domain(func(d *enrich.Domain) { d.MinPasswordLength = 7 })}},
			[]string{"corp.local"}, "longueur minimale 7, complexité exigée"},
		{"RMP-PROTO-003", enrich.Result{Domains: []enrich.Domain{domain(func(d *enrich.Domain) { d.ReversibleEncryption = true })}},
			[]string{"corp.local"}, "réversible"},
		{"RMP-PROTO-004", enrich.Result{Domains: []enrich.Domain{domain(func(d *enrich.Domain) { d.LockoutThreshold = 0 })}},
			[]string{"corp.local"}, "seuil 0"},
		{"RMP-PROTO-005", enrich.Result{Domains: []enrich.Domain{domain(func(d *enrich.Domain) {
			d.DomainFunctionalLevel, d.FunctionalLevelLabel = 6, "Windows Server 2012 R2"
		})}}, []string{"corp.local"}, "Windows Server 2012 R2 (6)"},

		{"RMP-PROTO-006", enrich.Result{Groups: []enrich.Group{
			{SAMAccountName: "Accès compatible pré-Windows 2000", SID: "S-1-5-32-554",
				WellKnownMemberSIDs: []string{"S-1-5-11", "S-1-5-7"}, WellKnownMembers: []string{"ANONYMOUS LOGON", "Authenticated Users"}},
			{SAMAccountName: "Utilisateurs", SID: "S-1-5-32-545", WellKnownMemberSIDs: []string{"S-1-5-7"}},
		}}, []string{"Accès compatible pré-Windows 2000"}, "ANONYMOUS LOGON"},
	}
}

func TestBatchRules(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	snap := &model.Snapshot{Meta: model.Meta{Sources: []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPADCS, model.SourceRPCRegistry, model.SourceLDAPTrusts, model.SourceLDAPPSO, model.SourceSMBGPOContent, model.SourceHTTPCA, model.SourceLDAPMSA, model.SourceLDAPSchema, model.SourceLDAPForest, model.SourceLDAPAuthN, model.SourceLDAPCDP, model.SourceHTTPPKI, model.SourceRPCDCRegistry, model.SourceRPCCoercion, model.SourceLDAPSACL, model.SourceLDAPCertMap, model.SourceLDAPDSHeuristics, model.SourceLDAPKDS, model.SourceLegacyProtocols, model.SourceLDAPSites, model.SourceLDAPBackup, model.SourceLDAPRODC, model.SourceLDAPDNS, model.SourceLDAPDMSA, model.SourceLDAPPwdMeta}}}
	for _, tc := range batchCases() {
		t.Run(tc.id, func(t *testing.T) {
			c, err := Compile(byID(t, rs, tc.id))
			if err != nil {
				t.Fatal(err)
			}
			er := tc.er
			f := c.Evaluate(snap, &er)
			if f.Status != StatusFail {
				t.Fatalf("statut %s (%s), échec attendu", f.Status, f.Reason)
			}
			var got []string
			for _, m := range f.Matches {
				got = append(got, m.Object)
				if m.Message == "" || strings.Contains(m.Message, "<no value>") {
					t.Errorf("%s : message vide ou incomplet : %q", m.Object, m.Message)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("objets relevés %v, attendus %v", got, tc.want)
			}
			if !strings.Contains(f.Matches[0].Message, tc.msg) {
				t.Errorf("message %q sans %q", f.Matches[0].Message, tc.msg)
			}

			// Sans les cas positifs, la règle doit être conforme.
			pass := removeHits(tc.er, tc.want)
			// Un objet non lu interdit « conforme » (voir unknown_test.go).
			want := StatusPass
			g := c.Evaluate(snap, &pass)
			if len(g.Unread) > 0 {
				want = StatusNotEvaluated
				t.Logf("non lus : %v", g.Unread)
			}
			if g.Status != want {
				t.Errorf("sans les cas positifs : %s %v", g.Status, g.Matches)
			}
		})
	}
}

func hyb(name, role string, mod func(*enrich.HybridAsset)) enrich.HybridAsset {
	h := enrich.HybridAsset{Name: name, Role: role, DN: "CN=" + name + ",OU=Users", AccountKind: "user", Enabled: true, PasswordAgeDays: 10}
	mod(&h)
	return h
}

func hybrid(h ...enrich.HybridAsset) enrich.Result { return enrich.Result{HybridAssets: h} }

// removeHits retire des collections les objets dont le nom figure dans hits.
func removeHits(er enrich.Result, hits []string) enrich.Result {
	in := func(n string) bool { return slices.Contains(hits, n) }
	er.DCSubnets = slices.DeleteFunc(slices.Clone(er.DCSubnets), func(s enrich.DCSubnet) bool { return in(s.Name) })
	er.ADBackups = slices.DeleteFunc(slices.Clone(er.ADBackups), func(b enrich.ADBackup) bool { return in(b.Name) })
	er.RODCPolicies = slices.DeleteFunc(slices.Clone(er.RODCPolicies), func(p enrich.RODCPolicy) bool { return in(p.Name) })
	er.DMSACreators = slices.DeleteFunc(slices.Clone(er.DMSACreators), func(c enrich.DMSACreator) bool { return in(c.Name) })
	er.DNSZones = slices.DeleteFunc(slices.Clone(er.DNSZones), func(z enrich.DNSZone) bool { return in(z.Name) })
	er.Users = slices.DeleteFunc(slices.Clone(er.Users), func(u enrich.User) bool { return in(u.SAMAccountName) })
	er.Computers = slices.DeleteFunc(slices.Clone(er.Computers), func(c enrich.Computer) bool { return in(c.SAMAccountName) })
	er.Accounts = slices.DeleteFunc(slices.Clone(er.Accounts), func(a enrich.Account) bool { return in(a.SAMAccountName) })
	er.Groups = slices.DeleteFunc(slices.Clone(er.Groups), func(g enrich.Group) bool { return in(g.SAMAccountName) })
	er.Templates = slices.DeleteFunc(slices.Clone(er.Templates), func(t enrich.Template) bool { return in(t.Name) })
	er.Authorities = slices.DeleteFunc(slices.Clone(er.Authorities), func(a enrich.Authority) bool { return in(a.Name) })
	er.Domains = slices.DeleteFunc(slices.Clone(er.Domains), func(d enrich.Domain) bool { return in(d.Name) })
	er.ControlPaths = slices.DeleteFunc(slices.Clone(er.ControlPaths), func(p enrich.ControlPath) bool { return in(p.Name) })
	er.AttackPaths = slices.DeleteFunc(slices.Clone(er.AttackPaths), func(p enrich.ControlPath) bool { return in(p.Name) })
	er.DCEventLogs = slices.DeleteFunc(slices.Clone(er.DCEventLogs), func(e enrich.DCEventLog) bool { return in(e.Name) })
	er.HybridAssets = slices.DeleteFunc(slices.Clone(er.HybridAssets), func(h enrich.HybridAsset) bool { return in(h.Name) })
	er.SACLChecks = slices.DeleteFunc(slices.Clone(er.SACLChecks), func(c enrich.SACLCheck) bool { return in(c.Name) })
	er.Trusts = slices.DeleteFunc(slices.Clone(er.Trusts), func(t enrich.Trust) bool { return in(t.Partner) })
	er.Tier1Paths = slices.DeleteFunc(slices.Clone(er.Tier1Paths), func(p enrich.ControlPath) bool { return in(p.Name) })
	er.MemberServers = slices.DeleteFunc(slices.Clone(er.MemberServers), func(m enrich.MemberServer) bool { return in(m.SAMAccountName) })
	er.GPOUserRights = slices.DeleteFunc(slices.Clone(er.GPOUserRights), func(g enrich.GPOUserRight) bool { return in(g.Name) })
	er.DCHardening = slices.DeleteFunc(slices.Clone(er.DCHardening), func(h enrich.DCHardening) bool { return in(h.Name) })
	er.DirectorySettings = slices.DeleteFunc(slices.Clone(er.DirectorySettings), func(d enrich.DirectorySettings) bool { return in(d.Name) })
	er.KDSRootKeys = slices.DeleteFunc(slices.Clone(er.KDSRootKeys), func(k enrich.KDSRootKey) bool { return in(k.Name) })
	er.HostHardening = slices.DeleteFunc(slices.Clone(er.HostHardening), func(h enrich.HostHardening) bool { return in(h.Name) })
	er.GPOLocalGroups = slices.DeleteFunc(slices.Clone(er.GPOLocalGroups), func(g enrich.GPOLocalGroup) bool { return in(g.Name) })
	er.ScriptSecrets = slices.DeleteFunc(slices.Clone(er.ScriptSecrets), func(g enrich.ScriptSecret) bool { return in(g.Name) })
	er.GPPPasswords = slices.DeleteFunc(slices.Clone(er.GPPPasswords), func(g enrich.GPPPassword) bool { return in(g.Name) })
	er.WebEnrollment = slices.DeleteFunc(slices.Clone(er.WebEnrollment), func(w enrich.WebEnrollment) bool { return in(w.URL) })
	er.PasswordPolicies = slices.DeleteFunc(slices.Clone(er.PasswordPolicies), func(p enrich.PasswordPolicy) bool { return in(p.Name) })
	er.Tier2Paths = slices.DeleteFunc(slices.Clone(er.Tier2Paths), func(p enrich.ControlPath) bool { return in(p.Name) })
	er.Delegations = slices.DeleteFunc(slices.Clone(er.Delegations), func(d enrich.Delegation) bool { return in(d.Name) })
	er.LAPSReaders = slices.DeleteFunc(slices.Clone(er.LAPSReaders), func(l enrich.LAPSComputer) bool { return in(l.SAMAccountName) })
	er.ManagedServiceAccounts = slices.DeleteFunc(slices.Clone(er.ManagedServiceAccounts), func(m enrich.ManagedServiceAccount) bool { return in(m.SAMAccountName) })
	er.ExternalTier0Members = slices.DeleteFunc(slices.Clone(er.ExternalTier0Members), func(m enrich.ForeignMember) bool { return in(m.Name) })
	er.ForestTier0Members = slices.DeleteFunc(slices.Clone(er.ForestTier0Members), func(m enrich.ForeignMember) bool { return in(m.Name) })
	er.ForestAdminGroups = slices.DeleteFunc(slices.Clone(er.ForestAdminGroups), func(g enrich.ForestAdminGroup) bool { return in(g.Name) })
	er.AuditPolicy = slices.DeleteFunc(slices.Clone(er.AuditPolicy), func(a enrich.AuditPolicy) bool { return in(a.Name) })
	er.CRLs = slices.DeleteFunc(slices.Clone(er.CRLs), func(c enrich.CRL) bool { return in(c.Name) })
	er.PKIEndpoints = slices.DeleteFunc(slices.Clone(er.PKIEndpoints), func(e enrich.PKIEndpoint) bool { return in(e.Name) })
	er.NTAuthCertificates = slices.DeleteFunc(slices.Clone(er.NTAuthCertificates), func(n enrich.NTAuthCertificate) bool { return in(n.Name) })
	return er
}

// Chaque règle intégrée doit avoir son cas de test.
func TestBatchCoverage(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	tested := map[string]bool{"RMP-KRB-001": true, "RMP-PKI-001": true} // rules_test.go
	for _, tc := range batchCases() {
		tested[tc.id] = true
	}
	for _, r := range rs {
		if !tested[r.ID] {
			t.Errorf("%s n'a pas de cas de test", r.ID)
		}
	}
	if len(rs) != 150 {
		t.Errorf("%d règles intégrées, 150 attendues", len(rs))
	}
}

// TestScope : seuls les objets de la portée sont évalués et comptés.
func TestScope(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(byID(t, rs, "RMP-PROTO-029"))
	if err != nil {
		t.Fatal(err)
	}
	snap := &model.Snapshot{Meta: model.Meta{Sources: []string{model.SourceLDAP, model.SourceSMBGPOContent}}}
	er := hosts(hh("DC01$"), hh("PC01$"), hh("SRV01$"))
	if f := c.Evaluate(snap, &er); f.Status != StatusPass || f.Checked != 1 {
		t.Errorf("statut %s, %d examiné(s) (1 attendu)", f.Status, f.Checked)
	}
	bad := *byID(t, rs, "RMP-PROTO-029")
	bad.Condition.Scope = "obj.inconnu"
	if _, err := Compile(&bad); err == nil || !strings.Contains(err.Error(), "portée invalide") {
		t.Errorf("portée invalide : %v", err)
	}
}

// tier2Users : comptes Tier 0 pour RMP-TIER-002 (silo appliqué = conforme).
func tier2Users() []enrich.User {
	inSilo := func(name string, opts ...func(*enrich.UserAuthN)) enrich.User {
		u := enrich.User{Account: acct(name, priv), UserAuthN: enrich.UserAuthN{
			AuthnPolicySilo: "Silo-T0", AuthnSiloMember: true, AuthnSiloEnforced: true,
			AuthnPolicy: "Pol-T0", AuthnPolicyEnforced: true, AuthnPolicyRestrictsFrom: true,
			TGTLifetimeMinutes: 120, TGTLifetimeOrigin: "stratégie « Pol-T0 »",
		}}
		for _, o := range opts {
			o(&u.UserAuthN)
		}
		return u
	}
	noSilo := enrich.User{Account: acct("hit_nosilo", priv), UserAuthN: enrich.UserAuthN{TGTLifetimeMinutes: 240, TGTLifetimeOrigin: "Protected Users"}}
	rid500 := enrich.User{Account: acct("ok_rid500", priv, func(a *enrich.Account) { a.RID = 500 })}
	gmsa := enrich.User{Account: msa(acct("ok_gmsa", priv)), IsManagedServiceAccount: true}
	return []enrich.User{
		inSilo("hit_audit", func(a *enrich.UserAuthN) { a.AuthnSiloEnforced = false }),
		inSilo("hit_long", func(a *enrich.UserAuthN) {
			a.TGTLifetimeMinutes, a.TGTLifetimeOrigin = 600, "stratégie Kerberos du domaine (défaut de Windows)"
		}),
		noSilo,
		inSilo("hit_nouser", func(a *enrich.UserAuthN) { a.AuthnSiloMember, a.AuthnSiloEnforced = false, false }),
		inSilo("hit_open", func(a *enrich.UserAuthN) { a.AuthnPolicyRestrictsFrom = false }),
		inSilo("ok_silo"),
		inSilo("ok_silo_240", func(a *enrich.UserAuthN) { a.TGTLifetimeMinutes = 240 }),
		rid500, gmsa,
		{Account: acct("ok_user")},
	}
}

// crl construit une CRL de base valide, signée par une autorité active, dont
// la prochaine publication est planifiée.
func crl(name string, f func(*enrich.CRL)) enrich.CRL {
	dn := "CN=" + name + ",CN=CA01,CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
	c := enrich.CRL{
		Name: name, DistinguishedName: dn, Host: "CA01", Kind: "base", Issuer: "CN=" + name,
		Source: "ldap", Location: "ldap:///" + dn, Parsed: true, SignatureVerified: true, IssuerActive: true,
		ThisUpdate: "2026-12-11 07:00 UTC", NextUpdate: "2026-12-18 07:00 UTC", NextPublish: "2026-12-17 07:00 UTC",
		HasNextPublish: true, HoursRemaining: 100,
	}
	f(&c)
	return c
}

func ntauth(subject, origin string, expired bool) enrich.NTAuthCertificate {
	n := enrich.NTAuthCertificate{Name: subject, Subject: subject, SHA1: "AA11", NotAfter: "2030-01-01 00:00 UTC", Expired: expired, Origin: origin}
	if ca, ok := strings.CutPrefix(origin, "autorité d'entreprise "); ok {
		n.EnterpriseCA = ca
	}
	return n
}

// emergencyUsers : comptes pour RMP-PRIV-015.
func emergencyUsers() []enrich.User {
	sound := func(name string, opts ...func(*enrich.Account)) enrich.User {
		u := enrich.User{Account: acct(name, append([]func(*enrich.Account){priv, func(a *enrich.Account) {
			a.NotDelegated, a.LastLogonDays, a.PasswordAgeDays = true, 200, 100
		}}, opts...)...)}
		u.Emergency, u.EmergencySource, u.EmergencyGaps = true, "déclaré (--emergency-account)", []string{}
		return u
	}
	withGaps := func(u enrich.User, gaps ...string) enrich.User {
		u.EmergencyGaps = gaps
		return u
	}
	rid500 := withGaps(sound("hit_rid500", func(a *enrich.Account) { a.RID = 500 }), "délégation possible")
	rid500.SAMAccountName, rid500.EmergencySource = "hit_rid500", "RID 500"
	out := []enrich.User{
		rid500,
		withGaps(sound("hit_used"), "utilisé il y a 2 jour(s) sans changement de mot de passe depuis (mot de passe de 40 jour(s))"),
		withGaps(sound("hit_weak"), "2 SPN (Kerberoasting)", "RC4 ou DES accepté pour Kerberos"),
		sound("ok_sealed"),
		withGaps(sound("ok_disabled", disabled), "délégation possible"),
		{Account: acct("ok_regular", priv)},
	}
	return out
}

// emergencyUser : compte de secours déclaré, privilégié, hors Protected Users et silo.
func emergencyUser(name string) enrich.User {
	u := enrich.User{Account: acct(name, priv)}
	u.Emergency, u.EmergencySource, u.EmergencyGaps = true, "déclaré (--emergency-account)", []string{}
	return u
}

// endpoint construit un point HTTP conforme.
func endpoint(u, kind string, f func(*enrich.PKIEndpoint)) enrich.PKIEndpoint {
	e := enrich.PKIEndpoint{Name: u, Kind: kind, CA: "CORP-CA", Origin: "registre de CORP-CA", Reachable: true, Status: 200,
		ContentOK: true, SignerDaysRemaining: -1}
	if f != nil {
		f(&e)
	}
	return e
}
