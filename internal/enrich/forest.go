// internal/enrich/forest.go
//
// Contexte de forêt : ce que l'analyse d'un domaine sait des autres domaines
// de sa forêt.
//
//   - Collecte de forêt (collect --forest) : NewForestContext indexe les
//     principaux de tous les domaines collectés (SID, DN, nom, nature, et s'ils
//     sont privilégiés dans leur propre domaine). Un membre de groupe ou un
//     titulaire d'ACE venu d'un autre domaine est alors nommé et classé.
//   - Snapshot seul : seuls les SID des domaines liés par une approbation
//     interne à la forêt sont connus (objets trustedDomain, attribut
//     WITHIN_FOREST), ce qui suffit à reconnaître Enterprise Admins du domaine
//     racine dans un domaine enfant.
//
// Dans une forêt, Enterprise Admins, Schema Admins et Enterprise Key Admins
// (RID 519, 518 et 527 du domaine racine) sont Tier 0 de chaque domaine : ils
// y sont classés privilégiés dès que le SID du domaine racine est connu.
//
// Collections produites :
//   - external_tier0_members : principaux étrangers à la forêt (objets
//     ForeignSecurityPrincipals d'un SID de domaine) membres directs d'un
//     groupe Tier 0 ;
//   - forest_tier0_members : principaux d'un autre domaine de la forêt membres
//     directs d'un groupe Tier 0 (évaluable seulement si tous les domaines sont
//     connus : collecte de forêt, ou forêt d'un seul domaine) ;
//   - forest_admin_groups : Enterprise Admins et Schema Admins du domaine
//     racine, avec leurs membres hors compte Administrateur intégré.
package enrich

import (
	"fmt"
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// RID des groupes d'administration de la forêt (domaine racine).
const (
	ridSchemaAdmins        = 518
	ridEnterpriseAdmins    = 519
	ridEnterpriseKeyAdmins = 527
)

var forestAdminRIDs = []uint32{ridSchemaAdmins, ridEnterpriseAdmins, ridEnterpriseKeyAdmins}

// Origines d'un membre étranger.
const (
	OriginExternal = "external" // autre forêt ou domaine externe (FSP)
	OriginForest   = "forest"   // autre domaine de la même forêt
)

// ForestContext décrit les domaines d'une collecte de forêt.
type ForestContext struct {
	rootDNS string
	domains []forestDomainRef
	// principals : principaux de tous les domaines, par SID.
	principals map[string]foreignPrincipal
	byDN       map[string]string
	// complete : tous les domaines actifs de la forêt sont collectés.
	complete bool
}

type forestDomainRef struct {
	dns, netbios, dn string
	sid              winsec.SID
}

type foreignPrincipal struct {
	name, kind, dn, domain  string
	enabled, homePrivileged bool
}

// NewForestContext indexe les principaux de tous les domaines d'une collecte
// de forêt.
func NewForestContext(b *model.ForestBundle) *ForestContext {
	c := &ForestContext{
		rootDNS:    strings.ToLower(b.Forest.RootDomain),
		principals: map[string]foreignPrincipal{},
		byDN:       map[string]string{},
	}
	collected := map[string]bool{}
	for _, s := range b.Domains {
		dns := strings.ToLower(s.Domain.DNSName)
		collected[dns] = true
		nb := s.Domain.NetBIOSName
		if nb == "" {
			nb = strings.ToUpper(strings.Split(dns, ".")[0])
		}
		c.domains = append(c.domains, forestDomainRef{dns: dns, netbios: nb, dn: strings.ToLower(s.Domain.DN), sid: s.Domain.SID})
		home := NewDirectory(s)
		add := func(p model.Principal, kind string, enabled bool) {
			if p.SID.IsZero() {
				return
			}
			name := p.SAMAccountName
			if name == "" {
				name = p.Name
			}
			key := p.SID.String()
			hp := home.bySID[key]
			c.principals[key] = foreignPrincipal{name: nb + `\` + name, kind: kind, dn: p.DN, domain: dns,
				enabled: enabled, homePrivileged: hp != nil && hp.Privileged}
			if p.DN != "" {
				c.byDN[strings.ToLower(p.DN)] = key
			}
		}
		for _, u := range s.Users {
			add(u.Principal, KindUser, u.Enabled)
		}
		for _, cp := range s.Computers {
			add(cp.Principal, KindComputer, cp.Enabled)
		}
		for _, g := range s.Groups {
			add(g.Principal, KindGroup, true)
		}
	}
	c.complete = true
	for _, d := range b.Forest.Domains {
		if !d.Disabled && !collected[strings.ToLower(d.DNSName)] {
			c.complete = false
		}
	}
	return c
}

// forestView est le contexte de forêt vu depuis un domaine.
type forestView struct {
	own      winsec.SID
	ownDN    string            // partition du domaine audité, en minuscules
	root     winsec.SID        // nul si inconnu
	domains  map[string]string // SID de domaine (autres domaines de la forêt) → nom DNS
	otherDNs []forestDomainRef // partitions des autres domaines (pour reconnaître un DN)
	ctx      *ForestContext    // nil sans collecte de forêt
	// known : la forêt est connue (champ forest du snapshot ou collecte de
	// forêt) ; complete : tous ses domaines actifs le sont.
	known, complete bool
}

// newForestView construit la vue d'un domaine, depuis la collecte de forêt
// si elle est fournie, sinon depuis le snapshot (forêt et approbations).
func newForestView(snap *model.Snapshot, ctx *ForestContext) *forestView {
	v := &forestView{own: snap.Domain.SID, ownDN: strings.ToLower(snap.Domain.DN), domains: map[string]string{}, ctx: ctx}
	own := strings.ToLower(snap.Domain.DNSName)
	rootDNS := strings.ToLower(snap.Domain.ForestDNSName)
	if snap.Forest != nil && snap.Forest.RootDomain != "" {
		rootDNS = strings.ToLower(snap.Forest.RootDomain)
	}
	if ctx != nil {
		v.known, v.complete = true, ctx.complete
		if ctx.rootDNS != "" {
			rootDNS = ctx.rootDNS
		}
		for _, d := range ctx.domains {
			if d.dns == own {
				continue
			}
			v.otherDNs = append(v.otherDNs, d)
			if !d.sid.IsZero() {
				v.domains[d.sid.String()] = d.dns
			}
		}
	}
	if snap.Forest != nil {
		v.known = true
		active := 0
		for _, d := range snap.Forest.Domains {
			if !d.Disabled {
				active++
			}
			if strings.EqualFold(d.DNSName, own) || ctx != nil {
				continue
			}
			v.otherDNs = append(v.otherDNs, forestDomainRef{dns: strings.ToLower(d.DNSName), netbios: d.NetBIOSName, dn: strings.ToLower(d.DN)})
		}
		if ctx == nil && active <= 1 {
			v.complete = true
		}
	}
	// Approbations internes à la forêt : SID des domaines voisins.
	for _, t := range snap.Trusts {
		if t.Attributes&model.TrustWithinForest == 0 || t.SID == "" {
			continue
		}
		if _, err := winsec.ParseSIDString(t.SID); err == nil {
			if _, ok := v.domains[t.SID]; !ok {
				v.domains[t.SID] = strings.ToLower(t.Partner)
			}
		}
	}
	if rootDNS == own || rootDNS == "" {
		v.root = v.own
	} else {
		for sid, dns := range v.domains {
			if dns == rootDNS {
				v.root = winsec.MustParseSIDString(sid)
			}
		}
	}
	return v
}

// domainOf renvoie le nom DNS de l'autre domaine de la forêt dont relève sid.
func (v *forestView) domainOf(sid winsec.SID) string {
	if v == nil {
		return ""
	}
	dom, ok := sid.Domain()
	if !ok || dom.Equal(v.own) {
		return ""
	}
	return v.domains[dom.String()]
}

// isForestAdmin : Enterprise Admins, Schema Admins ou Enterprise Key Admins
// du domaine racine.
func (v *forestView) isForestAdmin(sid winsec.SID) bool {
	if v == nil || v.root.IsZero() {
		return false
	}
	dom, ok := sid.Domain()
	if !ok || !dom.Equal(v.root) {
		return false
	}
	for _, r := range forestAdminRIDs {
		if sid.RID() == r {
			return true
		}
	}
	return false
}

// otherDomainOfDN renvoie l'autre domaine de la forêt qui contient dn : la
// partition la plus longue dont dn est un descendant. Un DN du domaine audité
// (emea.corp.local) est aussi un suffixe de la racine (corp.local) : la
// partition du domaine audité, plus longue, l'emporte alors.
func (v *forestView) otherDomainOfDN(dn string) (forestDomainRef, bool) {
	if v == nil {
		return forestDomainRef{}, false
	}
	l := strings.ToLower(dn)
	under := func(part string) bool { return part != "" && (l == part || strings.HasSuffix(l, ","+part)) }
	best := forestDomainRef{}
	for _, d := range v.otherDNs {
		if under(d.dn) && len(d.dn) > len(best.dn) {
			best = d
		}
	}
	if best.dn == "" || (under(v.ownDN) && len(v.ownDN) > len(best.dn)) {
		return forestDomainRef{}, false
	}
	return best, true
}

// ForeignMember est un membre d'un groupe Tier 0 venu d'ailleurs.
type ForeignMember struct {
	// Name : « groupe / membre » (nom de l'objet dans les constats).
	Name     string `json:"name" expr:"name"`
	Group    string `json:"group" expr:"group"`
	GroupSID string `json:"groupSid" expr:"groupSid"`
	GroupDN  string `json:"groupDn" expr:"groupDn"`
	Member   string `json:"member" expr:"member"`
	// MemberSID : vide si le membre n'a pas pu être résolu.
	MemberSID  string `json:"memberSid" expr:"memberSid"`
	MemberDN   string `json:"memberDn" expr:"memberDn"`
	MemberKind string `json:"memberKind" expr:"memberKind"`
	// Origin : external (autre forêt, FSP) ou forest (autre domaine de la forêt).
	Origin string `json:"origin" expr:"origin"`
	// MemberDomain : domaine du membre (DNS pour la forêt, SID de domaine pour
	// un principal externe).
	MemberDomain string `json:"memberDomain" expr:"memberDomain"`
	// ForestAdmin : Enterprise Admins, Schema Admins ou Enterprise Key Admins
	// du domaine racine (appartenance attendue).
	ForestAdmin bool `json:"forestAdmin" expr:"forestAdmin"`
	// HomePrivileged : le membre est privilégié dans son propre domaine.
	HomePrivileged bool `json:"homePrivileged" expr:"homePrivileged"`
	Enabled        bool `json:"enabled" expr:"enabled"`
}

// enrichForeignMembers liste les membres directs des groupes Tier 0 venus d'une
// autre forêt (external) ou d'un autre domaine de la forêt (forest).
func enrichForeignMembers(snap *model.Snapshot, d *Directory) (external, forest []ForeignMember) {
	external, forest = []ForeignMember{}, []ForeignMember{}
	for _, g := range snap.Groups {
		gp := d.bySID[g.SID.String()]
		if gp == nil || !gp.Privileged {
			continue
		}
		name := g.SAMAccountName
		if name == "" {
			name = g.Name
		}
		base := ForeignMember{Group: name, GroupSID: g.SID.String(), GroupDN: g.DN}
		for _, dn := range g.Members {
			l := strings.ToLower(dn)
			if strings.Contains(l, ",cn=foreignsecurityprincipals,") {
				rdn, _, _ := strings.Cut(dn, ",")
				sid, err := winsec.ParseSIDString(strings.TrimPrefix(strings.TrimPrefix(rdn, "CN="), "cn="))
				if err != nil {
					continue
				}
				dom, ok := sid.Domain()
				if !ok || dom.Equal(d.domain) {
					continue // SID bien connu (Authenticated Users…) ou local
				}
				m := base
				m.MemberSID, m.MemberDN, m.Member, m.MemberKind = sid.String(), dn, sid.String(), KindUnknown
				if p := d.bySID[sid.String()]; p != nil && p.Name != "" {
					m.Member = p.Name
				}
				if fd := d.forest.domainOf(sid); fd != "" {
					// FSP d'un domaine de la forêt : inhabituel, traité comme tel.
					m.Origin, m.MemberDomain = OriginForest, fd
					m.ForestAdmin = d.forest.isForestAdmin(sid)
					forest = append(forest, m)
					continue
				}
				m.Origin, m.MemberDomain, m.Enabled = OriginExternal, dom.String(), true
				external = append(external, m)
				continue
			}
			// Un DN hors des partitions des autres domaines relève du domaine
			// audité (l'index byDN contient aussi les principaux étrangers
			// déjà résolus : il ne permet pas de trancher).
			od, ok := d.forest.otherDomainOfDN(dn)
			if !ok {
				continue
			}
			m := base
			m.Origin, m.MemberDomain, m.MemberDN, m.MemberKind, m.Enabled = OriginForest, od.dns, dn, KindUnknown, true
			m.Member = rdnValue(dn)
			if od.netbios != "" {
				m.Member = od.netbios + `\` + m.Member
			}
			if ctx := d.forest.ctx; ctx != nil {
				if sid, ok := ctx.byDN[strings.ToLower(dn)]; ok {
					fp := ctx.principals[sid]
					m.MemberSID, m.Member, m.MemberKind, m.Enabled, m.HomePrivileged = sid, fp.name, fp.kind, fp.enabled, fp.homePrivileged
					m.ForestAdmin = d.forest.isForestAdmin(winsec.MustParseSIDString(sid))
				}
			}
			forest = append(forest, m)
		}
	}
	sortForeign := func(s []ForeignMember) {
		for i := range s {
			s[i].Name = s[i].Group + " / " + s[i].Member
		}
		sort.Slice(s, func(i, j int) bool {
			if s[i].Group != s[j].Group {
				return s[i].Group < s[j].Group
			}
			return s[i].Member < s[j].Member
		})
	}
	sortForeign(external)
	sortForeign(forest)
	return external, forest
}

// forestMembersUnavailable explique pourquoi les membres venus d'autres
// domaines de la forêt ne peuvent pas être évalués.
func forestMembersUnavailable(v *forestView) string {
	if v == nil {
		return "domaines de la forêt inconnus"
	}
	switch {
	case !v.known:
		return "domaines de la forêt inconnus (snapshot antérieur à la v1.7 ou partition de configuration illisible)"
	case !v.complete && v.ctx == nil:
		return "forêt de plusieurs domaines : analyser la collecte de forêt (collect --forest) pour résoudre les membres venus des autres domaines"
	case !v.complete:
		return "un ou plusieurs domaines de la forêt n'ont pas été collectés"
	}
	return ""
}

// ForestAdminGroup est Enterprise Admins ou Schema Admins du domaine racine.
type ForestAdminGroup struct {
	Name string `json:"name" expr:"name"`
	SID  string `json:"sid" expr:"sid"`
	DN   string `json:"dn" expr:"dn"`
	RID  uint32 `json:"rid" expr:"rid"`
	// Members : comptes membres (transitifs), hors Administrateur intégré
	// (RID 500 du domaine racine, membre par défaut).
	Members []string `json:"members" expr:"members"`
	Count   int      `json:"count" expr:"count"`
}

// enrichForestAdminGroups renvoie Enterprise Admins et Schema Admins si le
// domaine analysé est la racine de la forêt (vide sinon).
func enrichForestAdminGroups(snap *model.Snapshot, d *Directory) []ForestAdminGroup {
	out := []ForestAdminGroup{}
	if d.forest == nil || d.domain.IsZero() || !d.forest.root.Equal(d.domain) {
		return out
	}
	builtinAdmin := d.domain.WithRID(500).String()
	for _, g := range snap.Groups {
		rid := g.SID.RID()
		if (rid != ridEnterpriseAdmins && rid != ridSchemaAdmins) || !d.isDomainRID(g.SID, rid) {
			continue
		}
		name := g.SAMAccountName
		if name == "" {
			name = g.Name
		}
		fg := ForestAdminGroup{Name: name, SID: g.SID.String(), DN: g.DN, RID: rid, Members: []string{}}
		for _, m := range d.transitiveMembers(g.SID.String()) {
			p := d.bySID[m]
			if p == nil || m == builtinAdmin || p.Kind == KindGroup || p.Kind == KindWellKnown {
				continue
			}
			label := p.Name
			if p.Kind == KindUser && !p.Enabled {
				label += " (désactivé)"
			}
			fg.Members = append(fg.Members, label)
		}
		sort.Strings(fg.Members)
		fg.Count = len(fg.Members)
		out = append(out, fg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RID > out[j].RID })
	return out
}

// transitiveMembers renvoie les membres (directs ou non) d'un groupe.
func (d *Directory) transitiveMembers(group string) []string {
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

// String décrit la vue (débogage et inspect).
func (v *forestView) String() string {
	if v == nil {
		return "forêt inconnue"
	}
	return fmt.Sprintf("racine %s, %d autre(s) domaine(s) de SID connu, complète : %t", v.root, len(v.domains), v.complete)
}

// principal renvoie un principal d'un autre domaine (c peut être nil).
func (c *ForestContext) principal(sid string) (foreignPrincipal, bool) {
	if c == nil {
		return foreignPrincipal{}, false
	}
	p, ok := c.principals[sid]
	return p, ok
}

// privilegedGroupCount compte les groupes Tier 0 du domaine (objets examinés
// par les règles sur les membres venus d'ailleurs).
func (d *Directory) privilegedGroupCount(snap *model.Snapshot) int {
	n := 0
	for _, g := range snap.Groups {
		if p := d.bySID[g.SID.String()]; p != nil && p.Privileged {
			n++
		}
	}
	return n
}
