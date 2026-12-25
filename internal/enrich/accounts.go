// internal/enrich/accounts.go
//
// Utilisateurs, ordinateurs et groupes enrichis (collections users, computers et
// groups des règles). Les champs reprennent les données brutes utiles aux
// règles, complétées par l'appartenance transitive (privileged, privilegedVia)
// et par des valeurs calculées à la date de collecte (passwordAgeDays).
//
// La collection accounts réunit utilisateurs et ordinateurs sous leur forme
// commune (Account) : les règles qui portent sur un drapeau de
// userAccountControl ou sur la délégation Kerberos s'appliquent aux deux.
package enrich

import (
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Natures de compte (Account.Kind).
const (
	AccountUser     = "user"
	AccountComputer = "computer"
	AccountMSA      = "msa" // gMSA, sMSA ou dMSA : mot de passe géré par AD
)

// Account est la partie commune aux utilisateurs et aux ordinateurs.
type Account struct {
	Kind                  string   `json:"kind" expr:"kind"` // user, computer, msa
	SAMAccountName        string   `json:"sAMAccountName" expr:"sAMAccountName"`
	DistinguishedName     string   `json:"distinguishedName" expr:"distinguishedName"`
	SID                   string   `json:"sid" expr:"sid"`
	RID                   uint32   `json:"rid" expr:"rid"`
	Enabled               bool     `json:"enabled" expr:"enabled"`
	UserAccountControl    uint32   `json:"userAccountControl" expr:"userAccountControl"`
	AdminCount            bool     `json:"adminCount" expr:"adminCount"`
	ServicePrincipalNames []string `json:"servicePrincipalNames" expr:"servicePrincipalNames"`
	Privileged            bool     `json:"privileged" expr:"privileged"`
	// PrivilegedVia contient les groupes privilégiés dont le compte est membre,
	// directement ou non, groupe principal compris.
	PrivilegedVia   []string `json:"privilegedVia" expr:"privilegedVia"`
	MemberOf        []string `json:"memberOf" expr:"memberOf"`               // noms des groupes transitifs
	PasswordAgeDays int      `json:"passwordAgeDays" expr:"passwordAgeDays"` // -1 si jamais défini
	LastLogonDays   int      `json:"lastLogonDays" expr:"lastLogonDays"`     // -1 si jamais connecté
	// KeyVersion : msDS-KeyVersionNumber (0 si illisible). Pour krbtgt : 2 à
	// la création du domaine, +1 par changement de mot de passe.
	KeyVersion int  `json:"keyVersion" expr:"keyVersion"`
	RC4Allowed bool `json:"rc4Allowed" expr:"rc4Allowed"`
	// WeakCertMappings : mappages de certificats faibles (ESC14).
	WeakCertMappings []string `json:"weakCertMappings" expr:"weakCertMappings"`
	DESAllowed       bool     `json:"desAllowed" expr:"desAllowed"`
	DelegatesTo      []string `json:"delegatesTo" expr:"delegatesTo"`         // délégation contrainte
	HasRBCD          bool     `json:"hasRbcd" expr:"hasRbcd"`                 // msDS-AllowedToActOnBehalfOfOtherIdentity
	KeyCredentials   int      `json:"keyCredentials" expr:"keyCredentials"`   // msDS-KeyCredentialLink
	SIDHistoryCount  int      `json:"sidHistoryCount" expr:"sidHistoryCount"` // sIDHistory
	// SIDHistory : SID de sIDHistory ; DangerousSIDHistory : ceux qui donnent
	// des droits inattendus (voir dangerousSIDHistory).
	SIDHistory          []string `json:"sidHistory" expr:"sidHistory"`
	DangerousSIDHistory []string `json:"dangerousSidHistory" expr:"dangerousSidHistory"`

	// Politique de mot de passe effective : PSO résultante (vide = politique
	// du domaine) et ses exigences. WeakerPasswordPolicy : la PSO résultante
	// est moins exigeante que la politique du domaine (voir enrich/pso.go).
	PSO                           string `json:"pso" expr:"pso"`
	EffectiveMinPasswordLength    int    `json:"effectiveMinPasswordLength" expr:"effectiveMinPasswordLength"`
	EffectiveComplexity           bool   `json:"effectiveComplexity" expr:"effectiveComplexity"`
	EffectiveReversibleEncryption bool   `json:"effectiveReversibleEncryption" expr:"effectiveReversibleEncryption"`
	WeakerPasswordPolicy          bool   `json:"weakerPasswordPolicy" expr:"weakerPasswordPolicy"`

	// Tier : tier0, tier1 ou vide (voir tier1.go).
	Tier string `json:"tier" expr:"tier"`

	// DescriptionSecret : la description paraît contenir un mot de passe (la
	// valeur n'est pas recopiée, voir hygiene.go).
	DescriptionSecret bool `json:"descriptionSecret" expr:"descriptionSecret"`

	// HiddenSPNs : SPN contenant des caractères invisibles, écrits <U+XXXX> ;
	// DelegatesToKrbtgt : délégation contrainte vers krbtgt (voir identity.go).
	HiddenSPNs        []string `json:"hiddenSpns" expr:"hiddenSpns"`
	DelegatesToKrbtgt bool     `json:"delegatesToKrbtgt" expr:"delegatesToKrbtgt"`

	PrimaryGroupID uint32 `json:"primaryGroupId" expr:"primaryGroupId"`
	CreatedDays    int    `json:"createdDays" expr:"createdDays"` // -1 si whenCreated inconnu

	// Drapeaux de userAccountControl, nommés pour la lisibilité des règles.
	PasswordNeverExpires    bool `json:"passwordNeverExpires" expr:"passwordNeverExpires"`       // DONT_EXPIRE_PASSWORD
	PasswordNotRequired     bool `json:"passwordNotRequired" expr:"passwordNotRequired"`         // PASSWD_NOTREQD
	PreauthNotRequired      bool `json:"preauthNotRequired" expr:"preauthNotRequired"`           // DONT_REQ_PREAUTH (AS-REP roasting)
	DESOnly                 bool `json:"desOnly" expr:"desOnly"`                                 // USE_DES_KEY_ONLY
	UnconstrainedDelegation bool `json:"unconstrainedDelegation" expr:"unconstrainedDelegation"` // TRUSTED_FOR_DELEGATION
	ProtocolTransition      bool `json:"protocolTransition" expr:"protocolTransition"`           // TRUSTED_TO_AUTH_FOR_DELEGATION
	NotDelegated            bool `json:"notDelegated" expr:"notDelegated"`                       // NOT_DELEGATED (« sensible »)
	ProtectedUsers          bool `json:"protectedUsers" expr:"protectedUsers"`                   // membre de Protected Users

	DomainController bool `json:"domainController" expr:"domainController"`
	ReadOnlyDC       bool `json:"readOnlyDc" expr:"readOnlyDc"`
	// DelegatesToDC : au moins un SPN de msDS-AllowedToDelegateTo désigne un
	// contrôleur de domaine (le compte peut obtenir un ticket pour un service
	// d'un DC au nom de n'importe quel utilisateur non protégé).
	DelegatesToDC bool `json:"delegatesToDc" expr:"delegatesToDc"`
	// RBCDPrincipals : principaux autorisés par
	// msDS-AllowedToActOnBehalfOfOtherIdentity à agir au nom des utilisateurs
	// auprès de ce compte (RBCD).
	RBCDPrincipals []string `json:"rbcdPrincipals" expr:"rbcdPrincipals"`
}

// User est un utilisateur enrichi.
type User struct {
	Account
	UserPrincipalName       string `json:"userPrincipalName" expr:"userPrincipalName"`
	IsManagedServiceAccount bool   `json:"isManagedServiceAccount" expr:"isManagedServiceAccount"`
	UserAuthN
	UserEmergency
	// UPNCollision : autre compte dont le nom de connexion est égal à
	// userPrincipalName (vide sinon, voir identity.go).
	UPNCollision           string `json:"upnCollision" expr:"upnCollision"`
	UPNCollisionPrivileged bool   `json:"upnCollisionPrivileged" expr:"upnCollisionPrivileged"`
	// PwdMetadataRead : métadonnées du mot de passe lues ; PwdDateForged : la
	// date pwdLastSet (PwdDateWritten) a été écrite après le dernier
	// changement réel du mot de passe (PwdRealChange), voir identity.go.
	PwdMetadataRead bool   `json:"pwdMetadataRead" expr:"pwdMetadataRead"`
	PwdDateForged   bool   `json:"pwdDateForged" expr:"pwdDateForged"`
	PwdDateWritten  string `json:"pwdDateWritten" expr:"pwdDateWritten"`
	PwdRealChange   string `json:"pwdRealChange" expr:"pwdRealChange"`
	// MSAKind : gmsa, smsa, dmsa ou vide ; Supersedes : compte auquel un dMSA
	// est déclaré succéder ; SupersedesPrivileged : ce compte est privilégié.
	MSAKind              string `json:"msaKind" expr:"msaKind"`
	Supersedes           string `json:"supersedes" expr:"supersedes"`
	SupersedesPrivileged bool   `json:"supersedesPrivileged" expr:"supersedesPrivileged"`
}

// Computer est un ordinateur enrichi.
type Computer struct {
	Account
	DNSHostName     string `json:"dnsHostName" expr:"dnsHostName"`
	OperatingSystem string `json:"operatingSystem" expr:"operatingSystem"`
	LAPS            string `json:"laps" expr:"laps"` // "", "legacy", "windows"
	// LAPSExpiredDays : jours écoulés depuis l'expiration du mot de passe LAPS
	// (0 s'il n'est pas expiré, -1 sans LAPS). Un mot de passe expiré depuis
	// longtemps sur un ordinateur actif signale un client LAPS qui ne le
	// renouvelle plus.
	LAPSExpiredDays int `json:"lapsExpiredDays" expr:"lapsExpiredDays"`
	// OSSupportEnd : fin de support Microsoft (vide si inconnue) ;
	// OSUnsupported : dépassée à la date de la collecte.
	OperatingSystemVersion string `json:"operatingSystemVersion" expr:"operatingSystemVersion"`
	OSSupportEnd           string `json:"osSupportEnd" expr:"osSupportEnd"`
	OSUnsupported          bool   `json:"osUnsupported" expr:"osUnsupported"`
	// BorrowedDCName : contrôleur de domaine dont cet ordinateur, qui n'en est
	// pas un, porte le dNSHostName (vide sinon, voir identity.go).
	BorrowedDCName string `json:"borrowedDcName" expr:"borrowedDcName"`
}

// Group est un groupe enrichi.
type Group struct {
	SAMAccountName    string   `json:"sAMAccountName" expr:"sAMAccountName"`
	DistinguishedName string   `json:"distinguishedName" expr:"distinguishedName"`
	SID               string   `json:"sid" expr:"sid"`
	RID               uint32   `json:"rid" expr:"rid"`
	Scope             string   `json:"scope" expr:"scope"`
	Security          bool     `json:"security" expr:"security"`
	Privileged        bool     `json:"privileged" expr:"privileged"`
	LowPrivileged     bool     `json:"lowPrivileged" expr:"lowPrivileged"`
	DirectMembers     int      `json:"directMembers" expr:"directMembers"`
	Members           []string `json:"members" expr:"members"` // noms des membres transitifs (hors principaux implicites)
	// WellKnownMemberSIDs : principaux bien connus (Everyone, ANONYMOUS LOGON,
	// Authenticated Users…) membres du groupe, directement ou non.
	WellKnownMemberSIDs []string `json:"wellKnownMemberSids" expr:"wellKnownMemberSids"`
	WellKnownMembers    []string `json:"wellKnownMembers" expr:"wellKnownMembers"`
	// Tier : tier0, tier1 ou vide (voir tier1.go).
	Tier string `json:"tier" expr:"tier"`
}

// RID du groupe Protected Users (domaine).
const ridProtectedUsers = 525

func (d *Directory) account(kind string, p model.Principal, a model.Account, dcs dcNames, now time.Time) Account {
	sid := p.SID.String()
	acc := Account{
		Kind: kind, SAMAccountName: p.SAMAccountName, DistinguishedName: p.DN, SID: sid, RID: p.SID.RID(),
		Enabled: a.Enabled, UserAccountControl: a.UserAccountControl, AdminCount: p.AdminCount,
		ServicePrincipalNames: nonNil(a.ServicePrincipalNames),
		PasswordAgeDays:       a.PasswordAgeDays(now), LastLogonDays: -1,
		RC4Allowed: model.RC4Allowed(a.SupportedEncryptionTypes), DESAllowed: model.DESAllowed(a.SupportedEncryptionTypes),
		DelegatesTo: nonNil(a.AllowedToDelegateTo), HasRBCD: len(a.AllowedToActOnBehalf) > 0,
		KeyCredentials: a.KeyCredentialLinks, SIDHistoryCount: len(p.SIDHistory),
		SIDHistory: sidStrings(p.SIDHistory), DangerousSIDHistory: d.dangerousSIDHistory(p.SIDHistory),
		PrivilegedVia: []string{}, MemberOf: []string{}, RBCDPrincipals: []string{},
		WeakCertMappings:  weakCertMappings(a.AltSecurityIdentities),
		DescriptionSecret: descriptionHasSecret(p.Description),
		HiddenSPNs:        hiddenSPNs(a.ServicePrincipalNames),
		DelegatesToKrbtgt: delegatesToKrbtgt(a.AllowedToDelegateTo),

		PrimaryGroupID: a.PrimaryGroupID, CreatedDays: -1,
		PasswordNeverExpires:    a.HasUAC(model.UACDontExpirePassword),
		PasswordNotRequired:     a.HasUAC(model.UACPasswdNotReqd),
		PreauthNotRequired:      a.HasUAC(model.UACDontReqPreauth),
		DESOnly:                 a.HasUAC(model.UACUseDESKeyOnly),
		UnconstrainedDelegation: a.HasUAC(model.UACTrustedForDelegation),
		ProtocolTransition:      a.HasUAC(model.UACTrustedToAuthForDelegation),
		NotDelegated:            a.HasUAC(model.UACNotDelegated),
		DomainController:        a.HasUAC(model.UACServerTrustAccount),
		ReadOnlyDC:              a.HasUAC(model.UACPartialSecretsAccount),
	}
	if a.KeyVersionNumber != nil {
		acc.KeyVersion = int(*a.KeyVersionNumber)
	}
	if a.LastLogonTimestamp != nil {
		acc.LastLogonDays = int(now.Sub(*a.LastLogonTimestamp).Hours() / 24)
	}
	if p.WhenCreated != nil {
		acc.CreatedDays = int(now.Sub(*p.WhenCreated).Hours() / 24)
	}
	for _, spn := range a.AllowedToDelegateTo {
		if dcs.match(spn) {
			acc.DelegatesToDC = true
		}
	}
	acc.RBCDPrincipals = d.rbcdPrincipals(a.AllowedToActOnBehalf)
	if pr, ok := d.bySID[sid]; ok {
		acc.Privileged = pr.Privileged
	}
	for _, g := range d.GroupsOf(sid) {
		gp := d.bySID[g]
		if gp == nil {
			continue
		}
		acc.MemberOf = append(acc.MemberOf, gp.Name)
		if d.isDomainRID(gp.sid, ridProtectedUsers) {
			acc.ProtectedUsers = true
		}
		if gp.Privileged {
			acc.PrivilegedVia = append(acc.PrivilegedVia, gp.Name)
		}
	}
	sort.Strings(acc.MemberOf)
	sort.Strings(acc.PrivilegedVia)
	return acc
}

func enrichAccounts(snap *model.Snapshot, d *Directory, now time.Time) ([]User, []Computer, []Group) {
	dcs := newDCNames(snap.Computers)
	users := make([]User, 0, len(snap.Users))
	for _, u := range snap.Users {
		kind := AccountUser
		if u.ManagedServiceAccount != "" {
			kind = AccountMSA
		}
		users = append(users, User{
			Account:                 d.account(kind, u.Principal, u.Account, dcs, now),
			UserPrincipalName:       u.UserPrincipalName,
			IsManagedServiceAccount: u.ManagedServiceAccount != "",
			MSAKind:                 u.ManagedServiceAccount,
		})
	}
	for i := range users {
		markForgedPasswordDate(&users[i], snap.Users[i])
	}
	computers := make([]Computer, 0, len(snap.Computers))
	for _, c := range snap.Computers {
		osEnd := osSupportEnd(c.OperatingSystem, c.OperatingSystemVersion)
		computers = append(computers, Computer{
			Account:     d.account(AccountComputer, c.Principal, c.Account, dcs, now),
			DNSHostName: c.DNSHostName, OperatingSystem: c.OperatingSystem, LAPS: c.LAPSKind,
			LAPSExpiredDays:        lapsExpiredDays(c.LAPSExpiration, now),
			OperatingSystemVersion: c.OperatingSystemVersion, OSSupportEnd: osEnd, OSUnsupported: unsupportedAt(osEnd, now),
		})
	}
	groups := make([]Group, 0, len(snap.Groups))
	for _, g := range snap.Groups {
		sid := g.SID.String()
		eg := Group{
			SAMAccountName: g.SAMAccountName, DistinguishedName: g.DN, SID: sid, RID: g.SID.RID(),
			Scope: g.Scope, Security: g.Security, DirectMembers: len(d.members[sid]), Members: []string{},
			WellKnownMemberSIDs: []string{}, WellKnownMembers: []string{},
		}
		if p, ok := d.bySID[sid]; ok {
			eg.Privileged, eg.LowPrivileged = p.Privileged, p.LowPrivileged
		}
		for _, m := range d.MembersOf(sid) {
			p := d.bySID[m]
			switch {
			case p == nil:
			case p.Kind == KindWellKnown:
				eg.WellKnownMemberSIDs = append(eg.WellKnownMemberSIDs, p.SID)
				eg.WellKnownMembers = append(eg.WellKnownMembers, p.Name)
			default:
				eg.Members = append(eg.Members, p.Name)
			}
		}
		sort.Strings(eg.Members)
		sort.Strings(eg.WellKnownMemberSIDs)
		sort.Strings(eg.WellKnownMembers)
		groups = append(groups, eg)
	}
	markUPNCollisions(users, computers)
	markSuccessions(snap, users, computers)
	markBorrowedDCNames(computers)
	return users, computers, groups
}

// MembersOf renvoie les membres transitifs d'un groupe (SID).
func (d *Directory) MembersOf(group string) []string {
	seen := map[string]bool{group: true}
	queue := []string{group}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, m := range d.members[cur] {
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
				queue = append(queue, m)
			}
		}
	}
	return out
}

// Accounts renvoie utilisateurs et ordinateurs sous leur forme commune
// (collection accounts), triés par sAMAccountName.
func Accounts(users []User, computers []Computer) []Account {
	out := make([]Account, 0, len(users)+len(computers))
	for _, u := range users {
		out = append(out, u.Account)
	}
	for _, c := range computers {
		out = append(out, c.Account)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].SAMAccountName < out[j].SAMAccountName })
	return out
}

// rbcdPrincipals lit le descripteur de
// msDS-AllowedToActOnBehalfOfOtherIdentity : chaque ACE d'autorisation désigne
// un principal autorisé à agir au nom des utilisateurs auprès du compte. Un
// descripteur illisible est signalé par une entrée explicite plutôt qu'ignoré :
// sa simple présence justifie l'examen.
func (d *Directory) rbcdPrincipals(raw []byte) []string {
	out := []string{}
	if len(raw) == 0 {
		return out
	}
	sd, err := winsec.ParseSecurityDescriptor(raw)
	if err != nil {
		return append(out, "(descripteur illisible : "+err.Error()+")")
	}
	if sd.DACL == nil {
		return out
	}
	seen := map[string]bool{}
	for _, ace := range sd.DACL.ACEs {
		if !ace.Type.IsAllow() || ace.Raw != nil {
			continue
		}
		name := d.Lookup(ace.SID).Name
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// dcNames contient les noms (FQDN et nom court) des contrôleurs de domaine.
type dcNames map[string]bool

func newDCNames(computers []model.Computer) dcNames {
	n := dcNames{}
	for _, c := range computers {
		if !c.IsDomainController() {
			continue
		}
		if c.DNSHostName != "" {
			host := strings.ToLower(c.DNSHostName)
			n[host] = true
			n[strings.SplitN(host, ".", 2)[0]] = true
		}
		if c.SAMAccountName != "" {
			n[strings.ToLower(strings.TrimSuffix(c.SAMAccountName, "$"))] = true
		}
	}
	return n
}

// match indique si un SPN (service/hôte[:port][/nom]) désigne un DC.
func (n dcNames) match(spn string) bool {
	parts := strings.SplitN(spn, "/", 3)
	if len(parts) < 2 {
		return false
	}
	host := strings.ToLower(parts[1])
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return n[host]
}

func sidStrings(sids []winsec.SID) []string {
	out := make([]string, 0, len(sids))
	for _, s := range sids {
		out = append(out, s.String())
	}
	return out
}

// dangerousSIDHistory renvoie, avec leur nom quand il est connu, les SID
// d'historique qui donnent des droits inattendus :
//   - un SID du domaine audité lui-même : un historique de SID n'a de sens
//     qu'après une migration depuis un autre domaine ; un SID local est une
//     porte dérobée classique (injection de SID d'un compte privilégié) ;
//   - un SID bien connu d'un domaine quelconque (RID inférieur à 1000 :
//     Administrator, Domain Admins, Enterprise Admins…) ;
//   - un SID de groupe intégré (S-1-5-32-…, Administrators, Account Operators…).
func (d *Directory) dangerousSIDHistory(sids []winsec.SID) []string {
	out := []string{}
	for _, s := range sids {
		str := s.String()
		dom, isDomain := s.Domain()
		switch {
		case isDomain && !d.domain.IsZero() && dom.Equal(d.domain),
			isDomain && s.RID() < 1000,
			strings.HasPrefix(str, "S-1-5-32-"):
			name := d.Lookup(s).Name
			if name != str {
				name = name + " (" + str + ")"
			}
			out = append(out, name)
		}
	}
	return out
}

// lapsExpiredDays renvoie le nombre de jours écoulés depuis l'expiration du
// mot de passe LAPS : -1 sans LAPS, 0 s'il n'est pas encore expiré.
func lapsExpiredDays(exp *time.Time, now time.Time) int {
	if exp == nil {
		return -1
	}
	if !now.After(*exp) {
		return 0
	}
	return int(now.Sub(*exp).Hours() / 24)
}
