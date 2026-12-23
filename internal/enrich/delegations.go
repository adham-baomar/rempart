// internal/enrich/delegations.go
//
// Délégations explicites sur le domaine, les UO et les conteneurs
// (collection delegations).
//
// Une délégation est une ACE d'autorisation explicite (non héritée), posée
// sur la racine du domaine, une UO ou un conteneur, qui accorde à un principal
// non privilégié un droit d'administration : contrôle total, modification
// des permissions ou du propriétaire, écriture de propriétés, droits étendus
// (dont la réinitialisation des mots de passe), création ou suppression
// d'objets. Les droits de lecture seuls sont ignorés, sauf la lecture des
// attributs confidentiels LAPS. C'est la forme que prend l'assistance
// (helpdesk) : réinitialiser les mots de passe, déverrouiller les comptes,
// joindre les postes au domaine.
//
// La collection décrit chaque couple (objet, principal) : droits en clair,
// classes d'objets visées (héritage), tier de l'objet et du principal. Elle
// complète les chemins de contrôle, qui ne retiennent que les droits menant
// à un objet sensible, par l'inventaire des délégations elles-mêmes, pour
// repérer celles qui sont trop larges (racine du domaine, conteneurs par
// défaut) ou accordées à un compte nominatif au lieu d'un groupe.
package enrich

import (
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Delegation est l'ensemble des droits explicites d'un principal sur un objet.
type Delegation struct {
	Name          string `json:"name" expr:"name"` // « objet / principal »
	Container     string `json:"container" expr:"container"`
	ContainerDN   string `json:"containerDn" expr:"containerDn"`
	ContainerKind string `json:"containerKind" expr:"containerKind"` // domain, ou, container
	ContainerTier string `json:"containerTier" expr:"containerTier"`
	// Broad : racine du domaine ou conteneur par défaut des comptes
	// (CN=Users, CN=Computers) : la délégation couvre des comptes de tout tier.
	Broad          bool   `json:"broad" expr:"broad"`
	Trustee        string `json:"trustee" expr:"trustee"`
	TrusteeSID     string `json:"trusteeSid" expr:"trusteeSid"`
	TrusteeKind    string `json:"trusteeKind" expr:"trusteeKind"` // user, msa, computer, group, well_known, unknown
	TrusteeTier    string `json:"trusteeTier" expr:"trusteeTier"`
	TrusteeDN      string `json:"trusteeDn" expr:"trusteeDn"`
	OpenToAll      bool   `json:"openToAll" expr:"openToAll"`
	TrusteeEnabled bool   `json:"trusteeEnabled" expr:"trusteeEnabled"`
	// Rights : droits en clair, avec les classes visées (« sur user »).
	Rights []string `json:"rights" expr:"rights"`
	// AppliesTo : classes d'objets descendants visées (user, computer, group,
	// inetOrgPerson…, « tous »), ou « l'objet seul » sans héritage.
	AppliesTo []string `json:"appliesTo" expr:"appliesTo"`
	// ResetPassword : réinitialisation de mot de passe des comptes utilisateur
	// (droit dédié, tous les droits étendus ou contrôle total).
	ResetPassword bool `json:"resetPassword" expr:"resetPassword"`
	FullControl   bool `json:"fullControl" expr:"fullControl"`
}

// Libellés des droits délégués.
const (
	delegFullControl   = "contrôle total"
	delegWriteDACL     = "modification des permissions"
	delegWriteOwner    = "prise de propriété"
	delegAllExtended   = "tous les droits étendus"
	delegResetPassword = "réinitialisation du mot de passe"
	delegWriteAll      = "écriture de toutes les propriétés"
	delegLAPS          = "lecture du mot de passe LAPS"
)

// enrichDelegations inventorie les délégations explicites. Les comptes,
// ordinateurs et groupes doivent porter leur tier.
func enrichDelegations(snap *model.Snapshot, d *Directory, ix *model.SchemaIndex, t *Tiering,
	users []User, computers []Computer, groups []Group) []Delegation {
	out := []Delegation{}
	tiers, kinds := map[string]string{}, map[string]string{}
	for _, u := range users {
		tiers[u.SID], kinds[u.SID] = u.Tier, u.Kind
	}
	for _, c := range computers {
		tiers[c.SID], kinds[c.SID] = c.Tier, c.Kind
	}
	for _, g := range groups {
		tiers[g.SID] = g.Tier
	}
	laps := map[winsec.GUID]bool{}
	for _, kind := range []string{"legacy", "windows"} {
		for _, a := range lapsAttributes(ix, kind) {
			laps[a.guid] = true
		}
	}
	domDN := strings.ToLower(snap.Domain.DN)

	type target struct {
		name, dn, kind string
		sd             []byte
	}
	var targets []target
	if snap.Domain.DN != "" {
		targets = append(targets, target{name: snap.Domain.DNSName, dn: snap.Domain.DN, kind: KindDomain, sd: snap.Domain.SecurityDescriptor})
	}
	if cs := snap.Containers; cs != nil {
		for _, c := range cs.Items {
			if strings.ToLower(c.DN) == domDN {
				continue
			}
			kind := KindContainer
			if c.HasClass("organizationalUnit") {
				kind = KindOU
			}
			targets = append(targets, target{name: firstRDN(c.DN), dn: c.DN, kind: kind, sd: c.SecurityDescriptor})
		}
	}

	for _, tg := range targets {
		if len(tg.sd) == 0 {
			continue
		}
		desc, err := winsec.ParseSecurityDescriptor(tg.sd)
		if err != nil || desc.DACL == nil {
			continue // descripteur illisible : signalé par ControlEdges
		}
		byTrustee := map[string]*Delegation{}
		var order []string
		for _, a := range desc.DACL.ACEs {
			if !a.Type.IsAllow() || a.Type.IsCallback() || a.IsInherited() || isPlaceholder(a.SID) {
				continue
			}
			p := d.Lookup(a.SID)
			if p.Privileged || forestTier0(a.SID) || d.defaultTrustee(a.SID) || defaultDNSDelegation(tg.dn, p.Name) {
				continue
			}
			rights, reset, full := delegatedRights(a, ix, laps)
			if len(rights) == 0 {
				continue
			}
			dg := byTrustee[p.SID]
			if dg == nil {
				dg = &Delegation{
					Name: tg.name + " / " + p.Name, Container: tg.name, ContainerDN: tg.dn, ContainerKind: tg.kind,
					ContainerTier: tierLabel(t.tierOfDN(tg.dn)), Broad: isBroadContainer(tg.dn, domDN),
					Trustee: p.Name, TrusteeSID: p.SID, TrusteeKind: p.Kind, TrusteeTier: tiers[p.SID], TrusteeDN: p.DN,
					OpenToAll: p.LowPrivileged, TrusteeEnabled: p.Enabled, Rights: []string{}, AppliesTo: []string{},
				}
				if k := kinds[p.SID]; k != "" {
					dg.TrusteeKind = k
				}
				byTrustee[p.SID] = dg
				order = append(order, p.SID)
			}
			applies := appliesTo(a, ix)
			for _, r := range rights {
				label := r
				if applies != "tous" && applies != "l'objet seul" {
					label += " (sur " + applies + ")"
				}
				if !contains(dg.Rights, label) {
					dg.Rights = append(dg.Rights, label)
				}
			}
			if !contains(dg.AppliesTo, applies) {
				dg.AppliesTo = append(dg.AppliesTo, applies)
			}
			userScope := applies == "tous" || applies == "user" || applies == "inetOrgPerson"
			dg.ResetPassword = dg.ResetPassword || (reset && userScope)
			dg.FullControl = dg.FullControl || full
		}
		for _, sid := range order {
			dg := byTrustee[sid]
			sort.Strings(dg.Rights)
			sort.Strings(dg.AppliesTo)
			out = append(out, *dg)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// delegatedRights traduit une ACE en droits d'administration lisibles. reset :
// l'ACE permet de réinitialiser un mot de passe ; full : contrôle total.
func delegatedRights(a winsec.ACE, ix *model.SchemaIndex, laps map[winsec.GUID]bool) (rights []string, reset, full bool) {
	m := a.Mask.Normalize()
	if m.Has(winsec.DSGenericAll) {
		return []string{delegFullControl}, true, true
	}
	name := func(g winsec.GUID) string {
		if ix != nil {
			return ix.Name(g)
		}
		if n := winsec.GUIDName(g); n != "" {
			return n
		}
		return g.String()
	}
	obj := a.HasObjectType()
	if m.HasAny(winsec.RightWriteDACL) {
		rights = append(rights, delegWriteDACL)
	}
	if m.HasAny(winsec.RightWriteOwner) {
		rights = append(rights, delegWriteOwner)
	}
	if m.HasAny(winsec.RightDSControlAccess) {
		switch {
		case !obj:
			rights = append(rights, delegAllExtended)
			reset = true
		case a.ObjectType == winsec.RightUserForceChangePassword:
			rights = append(rights, delegResetPassword)
			reset = true
		case laps[a.ObjectType]:
			rights = append(rights, delegLAPS)
		case a.ObjectType == winsec.RightUserChangePassword || benignExtendedRight(a.ObjectType, name):
			// Changer son mot de passe en connaissant l'ancien, appliquer une
			// GPO, droits par défaut de Windows sans effet propre : sans danger.
		default:
			rights = append(rights, "droit étendu "+name(a.ObjectType))
		}
	}
	if m.HasAny(winsec.RightDSWriteProperty) {
		if obj {
			rights = append(rights, "écriture de "+name(a.ObjectType))
		} else {
			rights = append(rights, delegWriteAll)
		}
	}
	if m.HasAny(winsec.RightDSSelf) && obj {
		rights = append(rights, "écriture validée "+name(a.ObjectType))
	}
	if m.HasAny(winsec.RightDSCreateChild) {
		rights = append(rights, "création d'objets "+childClass(a, name))
	}
	if m.HasAny(winsec.RightDSDeleteChild) {
		rights = append(rights, "suppression d'objets "+childClass(a, name))
	}
	if m.HasAny(winsec.RightDelete | winsec.RightDSDeleteTree) {
		rights = append(rights, "suppression de l'objet")
	}
	return rights, reset, false
}

func childClass(a winsec.ACE, name func(winsec.GUID) string) string {
	if a.HasObjectType() {
		return name(a.ObjectType)
	}
	return "de toute classe"
}

// appliesTo décrit les objets visés par l'ACE : classe héritée, « tous » si
// l'ACE est héritable sans classe, « l'objet seul » sinon.
func appliesTo(a winsec.ACE, ix *model.SchemaIndex) string {
	if a.Flags&(winsec.ACEFlagContainerInherit|winsec.ACEFlagObjectInherit) == 0 {
		return "l'objet seul"
	}
	if a.HasInheritedObjectType() {
		if ix != nil {
			return ix.Name(a.InheritedObjectType)
		}
		if n := winsec.GUIDName(a.InheritedObjectType); n != "" {
			return n
		}
		return a.InheritedObjectType.String()
	}
	return "tous"
}

// isBroadContainer : racine du domaine ou conteneurs par défaut des comptes.
func isBroadContainer(dn, domDN string) bool {
	l := strings.ToLower(dn)
	return l == domDN || l == "cn=users,"+domDN || l == "cn=computers,"+domDN
}

// defaultTrustee écarte les principaux qui reçoivent des droits par défaut
// dans tout domaine (ils ne relèvent pas d'une délégation) : Pre-Windows 2000
// Compatible Access, Incoming Forest Trust Builders, Certificate Service DCOM Access, Windows Authorization Access Group,
// Terminal Server License Servers, Cert Publishers, RAS and IAS Servers,
// Enterprise Read-only Domain Controllers, Cloneable Domain Controllers.
func (d *Directory) defaultTrustee(sid winsec.SID) bool {
	switch sid.String() {
	case "S-1-5-32-554", "S-1-5-32-557", "S-1-5-32-560", "S-1-5-32-561", "S-1-5-32-574":
		return true
	}
	// 520 : Propriétaires créateurs de la stratégie de groupe (création de GPO
	// sous CN=Policies et conteneurs WMI, délégation par défaut).
	return d.isDomainRID(sid, 517, 520, 553, 498, 521, 522)
}

// guidApplyGroupPolicy est le droit étendu Apply-Group-Policy (MS-ADTS).
var guidApplyGroupPolicy = winsec.MustParseGUID("edacfd8f-ffb3-11d1-b41d-00a0c968f939")

// benignExtendedRights sont des droits étendus que Windows accorde par défaut
// (Authenticated Users sur la racine du domaine et CN=Builtin, lecture des GPO)
// et qui ne donnent aucun contrôle à eux seuls : l'écriture de
// userAccountControl reste nécessaire pour en tirer parti.
var benignExtendedRights = map[string]bool{
	"apply-group-policy":                            true,
	"enable-per-user-reversibly-encrypted-password": true,
	"unexpire-password":                             true,
	"update-password-not-required-bit":              true,
	"generate-rsop-planning":                        true,
	"generate-rsop-logging":                         true,
}

func benignExtendedRight(g winsec.GUID, name func(winsec.GUID) string) bool {
	if g == guidApplyGroupPolicy {
		return true
	}
	return benignExtendedRights[strings.ToLower(name(g))]
}

// defaultDNSDelegation reconnaît la délégation par défaut de DnsAdmins sur la
// partition DNS du domaine (CN=MicrosoftDNS,CN=System) ; les membres de
// DnsAdmins sont signalés par RMP-PRIV-006.
func defaultDNSDelegation(containerDN, trustee string) bool {
	dn := strings.ToLower(containerDN)
	return strings.EqualFold(trustee, "DnsAdmins") &&
		(strings.HasPrefix(dn, "cn=microsoftdns,cn=system,") || strings.Contains(dn, ",cn=microsoftdns,cn=system,"))
}

func tierLabel(tier int) string {
	switch tier {
	case 0:
		return Tier0
	case 1:
		return Tier1
	case 2:
		return Tier2
	}
	return TierNone
}

// delegationTargets compte les objets dont la DACL est inventoriée.
func delegationTargets(snap *model.Snapshot) int {
	n := 0
	if len(snap.Domain.SecurityDescriptor) > 0 {
		n++
	}
	if cs := snap.Containers; cs != nil {
		for _, c := range cs.Items {
			if len(c.SecurityDescriptor) > 0 && !strings.EqualFold(c.DN, snap.Domain.DN) {
				n++
			}
		}
	}
	return n
}
