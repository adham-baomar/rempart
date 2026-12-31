// internal/enrich/controls.go
//
// Arêtes de contrôle : qui peut prendre le contrôle de quel principal (ou du
// domaine) grâce aux permissions de son objet. Chaque arête relie un
// « trustee » (principal cité par la DACL, ou propriétaire) à une cible, avec
// les droits abusables qu'il y détient :
//
//	tous objets   GenericAll, WriteDacl, WriteOwner, Owner, GenericWrite (toutes propriétés)
//	utilisateur   ForceChangePassword, AddKeyCredentialLink (Shadow Credentials), WriteSPN
//	ordinateur    idem + WriteRBCD (msDS-AllowedToActOnBehalfOfOtherIdentity)
//	groupe        AddMember (attribut member), AddSelf (écriture validée Self-Membership)
//	domaine       DCSync (DS-Replication-Get-Changes + Get-Changes-All), WriteGPLink
//	UO            WriteGPLink (écriture de gPLink)
//	gMSA, dMSA    ReadGMSAPassword (autorisé par msDS-GroupMSAMembership à
//	              récupérer le mot de passe géré), WriteGMSAMembership
//	              (écriture de msDS-GroupMSAMembership : s'autoriser soi-même)
//	ordinateur    ReadLAPSPassword (lecture du mot de passe LAPS : administrateur
//	              local, donc maître du compte ordinateur ; voir laps.go)
//
// Avec la source ldap_containers, les UO, conteneurs, GPO et AdminSDHolder
// sont aussi des cibles, reliées aux objets qu'ils contrôlent par les arêtes
// structurelles de containers.go.
//
// Les droits sont évalués comme dans rights.go : contrôle d'accès Windows
// rejoué avec le jeton du trustee (refus, ordre des ACE, propriétaire). Les
// trustees Tier 0 sont ignorés : leur contrôle est attendu.
package enrich

import (
	"fmt"
	"sort"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Droits abusables (ControlEdge.Rights).
const (
	CtlGenericAll          = "GenericAll"
	CtlWriteDACL           = "WriteDacl"
	CtlWriteOwner          = "WriteOwner"
	CtlOwner               = "Owner"
	CtlGenericWrite        = "GenericWrite"
	CtlForceChangePassword = "ForceChangePassword"
	CtlAddKeyCredential    = "AddKeyCredentialLink"
	CtlWriteSPN            = "WriteSPN"
	CtlWriteRBCD           = "WriteRBCD"
	CtlAddMember           = "AddMember"
	CtlAddSelf             = "AddSelf"
	CtlDCSync              = "DCSync"
	CtlWriteGPLink         = "WriteGPLink"
	CtlReadGMSAPassword    = "ReadGMSAPassword"
	CtlWriteGMSAMembership = "WriteGMSAMembership"
	CtlReadLAPSPassword    = "ReadLAPSPassword"
)

// KindDomain désigne l'objet domaine dans les arêtes et les chemins.
const KindDomain = "domain"

// ControlEdge : Trustee peut abuser de Rights sur Target (Kind vide), ou
// arête structurelle (Kind = EdgeInherit, EdgeGPLink, EdgeGPO, EdgeImplies) :
// le contrôle de Trustee entraîne celui de Target.
type ControlEdge struct {
	Trustee *Principal `json:"trustee"`
	Target  *Principal `json:"target"`
	Rights  []string   `json:"rights,omitempty"`
	Kind    string     `json:"kind,omitempty"`
	// Tech : technique de l'arête quand elle ne vient pas d'une ACL (v2.0-beta,
	// voir hops.go : TechRBCD, TechConstrained, TechUnconstrained, TechADCS).
	Tech string `json:"tech,omitempty"`
	// CutOn : DN de l'objet sur lequel retirer les droits du trustee ferme
	// cette arête (modèle de certificat, autorité). Vide pour une ACL, où
	// c'est la cible, et pour les techniques qu'un retrait de droits ne ferme pas.
	CutOn string `json:"cut_on,omitempty"`
	// Conditional : l'arête dépend d'une condition non vérifiée par la
	// collecte ; Note la dit en clair.
	Conditional bool   `json:"conditional,omitempty"`
	Note        string `json:"note,omitempty"`
}

// controlChecks décrit, pour une nature d'objet, les droits à évaluer.
type controlCheck struct {
	name  string
	mask  winsec.AccessMask
	attr  winsec.GUID // attribut ou droit étendu visé ; nul : droit sur l'objet entier
	isCR  bool        // attr est un droit étendu ou une écriture validée (pas de jeu de propriétés)
	kinds []string
}

var controlChecks = []controlCheck{
	{name: CtlWriteDACL, mask: winsec.RightWriteDACL},
	{name: CtlWriteOwner, mask: winsec.RightWriteOwner},
	{name: CtlGenericWrite, mask: winsec.RightDSWriteProperty},
	{name: CtlForceChangePassword, mask: winsec.RightDSControlAccess, attr: winsec.RightUserForceChangePassword, isCR: true, kinds: []string{KindUser, KindComputer}},
	{name: CtlAddKeyCredential, mask: winsec.RightDSWriteProperty, attr: winsec.AttrKeyCredentialLink, kinds: []string{KindUser, KindComputer}},
	{name: CtlWriteSPN, mask: winsec.RightDSWriteProperty, attr: winsec.AttrServicePrincipalName, kinds: []string{KindUser, KindComputer}},
	{name: CtlWriteRBCD, mask: winsec.RightDSWriteProperty, attr: winsec.AttrAllowedToActOnBehalfOfOther, kinds: []string{KindComputer}},
	{name: CtlAddMember, mask: winsec.RightDSWriteProperty, attr: winsec.AttrMember, kinds: []string{KindGroup}},
	{name: CtlAddSelf, mask: winsec.RightDSSelf, attr: winsec.ValidatedWriteSelfMembership, isCR: true, kinds: []string{KindGroup}},
	{name: CtlWriteGPLink, mask: winsec.RightDSWriteProperty, attr: winsec.AttrGPLink, kinds: []string{KindDomain, KindOU}},
	// L'attribut n'existe que sur les gMSA et dMSA (nature « user » dans l'annuaire).
	{name: CtlWriteGMSAMembership, mask: winsec.RightDSWriteProperty, attr: winsec.AttrGroupMSAMembership, kinds: []string{KindUser}},
}

// controlTarget est un objet dont on calcule les arêtes entrantes.
type controlTarget struct {
	p  *Principal
	sd []byte
	// keep (facultatif) filtre les droits utiles sur cette cible ; retarget
	// (facultatif) redirige ou écarte l'arête (UO : liaison de GPO seule).
	keep     func(rights []string) bool
	retarget func(ControlEdge) (ControlEdge, bool)
}

// ControlEdges calcule les arêtes de contrôle vers les utilisateurs, groupes,
// ordinateurs, le domaine et, s'ils ont été collectés, les conteneurs, GPO et
// AdminSDHolder. ix (facultatif) donne les jeux de propriétés, pour qu'une ACE
// accordée sur un jeu couvre ses attributs. examined compte les objets dont la
// DACL a été analysée.
func (d *Directory) ControlEdges(snap *model.Snapshot, ix *model.SchemaIndex) (edges []ControlEdge, examined int, warnings []string) {
	var targets []controlTarget
	for _, u := range snap.Users {
		targets = append(targets, controlTarget{p: d.Lookup(u.SID), sd: u.SecurityDescriptor})
	}
	for _, c := range snap.Computers {
		targets = append(targets, controlTarget{p: d.Lookup(c.SID), sd: c.SecurityDescriptor})
	}
	for _, g := range snap.Groups {
		targets = append(targets, controlTarget{p: d.Lookup(g.SID), sd: g.SecurityDescriptor})
	}
	if dom := d.DomainNode(snap.Domain); dom != nil {
		targets = append(targets, controlTarget{p: dom, sd: snap.Domain.SecurityDescriptor})
	}
	cg := d.containerGraph(snap)
	targets = append(targets, cg.targets...)

	for _, t := range targets {
		if len(t.sd) == 0 || t.p == nil {
			continue
		}
		es, err := d.controlEdgesOf(t.p, t.sd, ix)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s : %v", t.p.Name, err))
			continue
		}
		examined++
		for _, e := range es {
			if t.keep != nil && !t.keep(e.Rights) {
				continue
			}
			if t.retarget != nil {
				var ok bool
				if e, ok = t.retarget(e); !ok {
					continue
				}
			}
			edges = append(edges, e)
		}
	}
	edges = append(edges, cg.edges...)
	examined += cg.examined
	warnings = append(warnings, cg.warnings...)

	// Lecture du mot de passe des gMSA et dMSA : la DACL de
	// msDS-GroupMSAMembership, et non celle de l'objet, en décide.
	for _, u := range snap.Users {
		if len(u.GroupMSAMembership) == 0 {
			continue
		}
		target := d.Lookup(u.SID)
		readers, err := d.msaReaders(u.GroupMSAMembership)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s : msDS-GroupMSAMembership %v", target.Name, err))
			continue
		}
		for _, r := range readers {
			if r.Privileged || forestTier0(r.sid) || r.SID == target.SID {
				continue
			}
			edges = append(edges, ControlEdge{Trustee: r, Target: target, Rights: []string{CtlReadGMSAPassword}})
		}
	}

	// Lecture du mot de passe LAPS : attributs confidentiels propres à la
	// forêt, résolus dans le schéma. L'arête rejoint celles déjà calculées
	// pour l'ordinateur (un même trustee peut aussi y détenir GenericAll…).
	for _, c := range snap.Computers {
		attrs := lapsAttributes(ix, c.LAPSKind)
		if len(attrs) == 0 || len(c.SecurityDescriptor) == 0 {
			continue
		}
		target := d.Lookup(c.SID)
		readers, err := d.lapsReaders(c.SecurityDescriptor, attrs, ix)
		if err != nil {
			continue // déjà signalé par l'analyse de la DACL de l'ordinateur
		}
		for _, r := range readers {
			if r.p.Privileged || forestTier0(r.p.sid) || r.p.SID == target.SID {
				continue
			}
			edges = append(edges, ControlEdge{Trustee: r.p, Target: target, Rights: []string{CtlReadLAPSPassword}})
		}
	}
	return edges, examined, warnings
}

// msaReaders renvoie les principaux autorisés par msDS-GroupMSAMembership à
// récupérer le mot de passe géré : contrôle d'accès rejoué avec le jeton de
// chaque principal cité (refus et appartenances compris), droit de lecture
// des propriétés. Une DACL absente autorise tout le monde.
func (d *Directory) msaReaders(raw []byte) ([]*Principal, error) {
	desc, err := winsec.ParseSecurityDescriptor(raw)
	if err != nil {
		return nil, fmt.Errorf("illisible : %w", err)
	}
	if desc.HasUnprotectiveDACL() {
		return []*Principal{d.Lookup(sidEveryone)}, nil
	}
	candidates := map[string]winsec.SID{}
	for _, a := range desc.DACL.ACEs {
		if a.Type.IsAllow() && !a.Type.IsCallback() && !isPlaceholder(a.SID) {
			candidates[a.SID.String()] = a.SID
		}
	}
	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var none winsec.GUID
	var out []*Principal
	for _, k := range keys {
		sid := candidates[k]
		tok := d.Token(sid)
		if ok, _ := desc.Evaluate(winsec.RightDSReadProperty, none, func(s winsec.SID) bool { return tok[s.String()] }); ok {
			out = append(out, d.Lookup(sid))
		}
	}
	return out, nil
}

// DomainNode renvoie le nœud qui représente l'objet domaine (Tier 0).
func (d *Directory) DomainNode(dom model.Domain) *Principal {
	if dom.SID.IsZero() {
		return nil
	}
	key := "domain:" + dom.SID.String()
	if p, ok := d.bySID[key]; ok {
		return p
	}
	name := dom.DNSName
	if name == "" {
		name = dom.SID.String()
	}
	p := &Principal{SID: key, Name: name, DN: dom.DN, Kind: KindDomain, Enabled: true, Privileged: true, sid: dom.SID}
	d.bySID[key] = p
	return p
}

func (d *Directory) controlEdgesOf(target *Principal, raw []byte, ix *model.SchemaIndex) ([]ControlEdge, error) {
	desc, err := winsec.ParseSecurityDescriptor(raw)
	if err != nil {
		return nil, fmt.Errorf("descripteur illisible : %w", err)
	}
	candidates := map[string]winsec.SID{}
	if desc.HasUnprotectiveDACL() {
		candidates[sidEveryone.String()] = sidEveryone
	} else {
		for _, a := range desc.DACL.ACEs {
			if a.Type.IsAllow() && !a.Type.IsCallback() && a.AppliesToObject() && !isPlaceholder(a.SID) {
				candidates[a.SID.String()] = a.SID
			}
		}
	}
	if desc.Owner != nil && !isPlaceholder(*desc.Owner) {
		candidates[desc.Owner.String()] = *desc.Owner
	}
	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []ControlEdge
	for _, k := range keys {
		sid := candidates[k]
		trustee := d.Lookup(sid)
		if trustee.Privileged || forestTier0(sid) || trustee.SID == target.SID || (target.Kind == KindDomain && sid.Equal(target.sid)) {
			continue
		}
		var rights []string
		if desc.HasUnprotectiveDACL() {
			rights = []string{CtlGenericAll}
		} else {
			rights = d.trusteeControls(desc, sid, target.Kind, ix)
		}
		if desc.Owner != nil && desc.Owner.Equal(sid) && !contains(rights, CtlGenericAll) {
			rights = append([]string{CtlOwner}, rights...)
		}
		if len(rights) > 0 {
			out = append(out, ControlEdge{Trustee: trustee, Target: target, Rights: rights})
		}
	}
	return out, nil
}

// trusteeControls évalue les droits abusables d'un trustee sur un objet.
func (d *Directory) trusteeControls(desc *winsec.SecurityDescriptor, sid winsec.SID, kind string, ix *model.SchemaIndex) []string {
	tok := d.Token(sid)
	holds := func(s winsec.SID) bool { return tok[s.String()] }
	var none winsec.GUID
	check := func(m winsec.AccessMask, types ...winsec.GUID) bool {
		if len(types) == 0 {
			types = []winsec.GUID{none}
		}
		ok, _ := desc.EvaluateTypes(m, types, holds)
		return ok
	}
	if check(winsec.DSGenericAll) {
		return []string{CtlGenericAll}
	}
	var rights []string
	if kind == KindDomain {
		if check(winsec.RightDSControlAccess, winsec.RightDSReplicationGetChanges) &&
			check(winsec.RightDSControlAccess, winsec.RightDSReplicationGetChangesAll) {
			rights = append(rights, CtlDCSync)
		}
	}
	genericWrite := false
	for _, c := range controlChecks {
		if len(c.kinds) > 0 && !contains(c.kinds, kind) {
			continue
		}
		var ok bool
		switch {
		case c.attr.IsZero():
			ok = check(c.mask)
		case c.isCR:
			ok = check(c.mask, c.attr)
		default:
			// Une écriture de toutes les propriétés couvre déjà l'attribut.
			if genericWrite {
				continue
			}
			types := []winsec.GUID{c.attr}
			if ix != nil {
				types = ix.CoveringObjectTypes(c.attr)
			}
			ok = check(c.mask, types...)
		}
		if ok {
			rights = append(rights, c.name)
			if c.name == CtlGenericWrite {
				genericWrite = true
			}
		}
	}
	// Écriture validée du SPN (Self) : équivalente pour un Kerberoasting ciblé.
	if (kind == KindUser || kind == KindComputer) && !genericWrite && !contains(rights, CtlWriteSPN) &&
		check(winsec.RightDSSelf, winsec.ValidatedWriteSPN) {
		rights = append(rights, CtlWriteSPN)
	}
	return rights
}

// forestTier0 reconnaît les groupes Tier 0 de la racine de forêt (Schema
// Admins, Enterprise Admins, Enterprise Key Admins) quand le domaine audité est
// un domaine enfant : leur SID appartient à un autre domaine.
func forestTier0(sid winsec.SID) bool {
	if _, ok := sid.Domain(); !ok {
		return false
	}
	switch sid.RID() {
	case 518, 519, 527:
		return true
	}
	return false
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
