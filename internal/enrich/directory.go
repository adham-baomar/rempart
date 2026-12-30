// internal/enrich/directory.go
//
// Annuaire enrichi : index des principaux par SID et par DN, appartenance
// transitive aux groupes, et classement de chaque principal en « privilégié »
// (tier 0) ou « faibles privilèges » (ouvert à une large population).
//
// Appartenance prise en compte :
//   - l'attribut member des groupes collectés ;
//   - le groupe principal (primaryGroupID), absent de member par construction ;
//   - les principaux de sécurité étrangers (CN=S-1-…,CN=ForeignSecurityPrincipals),
//     qui portent notamment Authenticated Users dans « Accès compatible pré-Windows 2000 » ;
//   - les SID implicites de tout compte authentifié : Everyone, Authenticated
//     Users et This Organization.
//
// Les cycles d'imbrication (autorisés par AD) sont gérés : chaque groupe n'est
// visité qu'une fois.
//
// Les RID 518, 519 et 527 (Schema Admins, Enterprise Admins, Enterprise Key
// Admins) sont rattachés au SID du domaine racine quand il est connu (voir
// forest.go), et à défaut au SID du domaine audité (exact pour la racine). Les
// principaux des autres domaines de la forêt sont nommés et rattachés à leur
// domaine si la collecte de forêt est fournie.
package enrich

import (
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Natures de principal.
const (
	KindUser      = "user"
	KindGroup     = "group"
	KindComputer  = "computer"
	KindWellKnown = "well_known"
	KindUnknown   = "unknown" // SID présent dans une ACL mais absent de la collecte
)

// Principal est un principal de sécurité enrichi. Les étiquettes expr donnent
// les noms employés par les règles YAML.
type Principal struct {
	SID           string `json:"sid" expr:"sid"`
	Name          string `json:"name" expr:"name"`
	DN            string `json:"dn,omitempty" expr:"dn"`
	Kind          string `json:"kind" expr:"kind"`
	Enabled       bool   `json:"enabled" expr:"enabled"`
	Privileged    bool   `json:"privileged" expr:"privileged"`
	LowPrivileged bool   `json:"lowPrivileged" expr:"lowPrivileged"`
	// Domain : nom DNS d'un autre domaine de la forêt dont relève le
	// principal (vide pour le domaine audité et les principaux bien connus).
	Domain string `json:"domain,omitempty" expr:"domain"`
	// HomePrivileged : principal d'un autre domaine, privilégié dans son
	// domaine (connu seulement avec la collecte de forêt).
	HomePrivileged bool `json:"homePrivileged,omitempty" expr:"homePrivileged"`

	sid winsec.SID
}

// SIDs bien connus utilisés par l'enrichissement.
var (
	sidEveryone         = winsec.MustParseSIDString("S-1-1-0")
	sidCreatorOwner     = winsec.MustParseSIDString("S-1-3-0")
	sidAnonymous        = winsec.MustParseSIDString("S-1-5-7")
	sidSelf             = winsec.MustParseSIDString("S-1-5-10")
	sidAuthenticated    = winsec.MustParseSIDString("S-1-5-11")
	sidThisOrganization = winsec.MustParseSIDString("S-1-5-15")
)

var wellKnownNames = map[string]string{
	"S-1-1-0":      "Everyone",
	"S-1-3-0":      "CREATOR OWNER",
	"S-1-3-4":      "OWNER RIGHTS",
	"S-1-5-2":      "NETWORK",
	"S-1-5-4":      "INTERACTIVE",
	"S-1-5-6":      "SERVICE",
	"S-1-5-7":      "ANONYMOUS LOGON",
	"S-1-5-9":      "ENTERPRISE DOMAIN CONTROLLERS",
	"S-1-5-10":     "SELF",
	"S-1-5-11":     "Authenticated Users",
	"S-1-5-15":     "This Organization",
	"S-1-5-18":     "SYSTEM",
	"S-1-5-19":     "LOCAL SERVICE",
	"S-1-5-20":     "NETWORK SERVICE",
	"S-1-5-32-544": "Administrators",
	"S-1-5-32-545": "Users",
	"S-1-5-32-546": "Guests",
	"S-1-5-32-548": "Account Operators",
	"S-1-5-32-549": "Server Operators",
	"S-1-5-32-550": "Print Operators",
	"S-1-5-32-551": "Backup Operators",
	"S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
	"S-1-5-32-555": "Remote Desktop Users",
	"S-1-5-32-578": "Hyper-V Administrators",
	"S-1-5-32-580": "Remote Management Users",
}

// Groupes et comptes tier 0. Builtin et SID universels.
var privilegedFixed = []string{
	"S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551",
	"S-1-5-9", "S-1-5-18",
}

// RID de domaine tier 0 : Administrator, krbtgt, Domain Admins, Domain
// Controllers, Schema Admins, Enterprise Admins, Key Admins, Enterprise Key Admins.
var privilegedRIDs = []uint32{500, 502, 512, 516, 518, 519, 526, 527}

// Principaux « ouverts à tous » : toute personne ayant un compte (ou aucun) en
// fait partie. Tout groupe qui en contient un, même indirectement, l'est aussi.
var broadFixed = []string{
	"S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-15", "S-1-5-4", "S-1-5-2",
	"S-1-5-32-545", "S-1-5-32-546", "S-1-5-32-554",
}

// RID de domaine ouverts : Domain Users, Domain Guests, Domain Computers.
var broadRIDs = []uint32{513, 514, 515}

// Directory est l'annuaire enrichi d'un snapshot.
type Directory struct {
	domain     winsec.SID
	bySID      map[string]*Principal
	byDN       map[string]string   // DN en minuscules → SID
	members    map[string][]string // groupe → membres directs (SID)
	memberOf   map[string][]string // principal → groupes directs (SID)
	groupsMemo map[string][]string
	// forest : contexte de forêt (nil pour l'annuaire d'un domaine seul,
	// construit par NewForestContext).
	forest *forestView
}

// NewDirectory construit l'annuaire à partir du snapshot seul.
func NewDirectory(snap *model.Snapshot) *Directory { return newDirectory(snap, nil) }

// newDirectory construit l'annuaire avec une vue de la forêt (nil : aucune).
func newDirectory(snap *model.Snapshot, forest *forestView) *Directory {
	d := &Directory{
		forest:     forest,
		domain:     snap.Domain.SID,
		bySID:      map[string]*Principal{},
		byDN:       map[string]string{},
		members:    map[string][]string{},
		memberOf:   map[string][]string{},
		groupsMemo: map[string][]string{},
	}
	for sid, name := range wellKnownNames {
		d.add(&Principal{SID: sid, Name: name, Kind: KindWellKnown, Enabled: true, sid: winsec.MustParseSIDString(sid)})
	}

	primary := map[string]uint32{}
	for _, u := range snap.Users {
		d.addAccount(u.Principal, KindUser, u.Enabled)
		primary[u.SID.String()] = u.PrimaryGroupID
	}
	for _, c := range snap.Computers {
		d.addAccount(c.Principal, KindComputer, c.Enabled)
		primary[c.SID.String()] = c.PrimaryGroupID
	}
	for _, g := range snap.Groups {
		d.addAccount(g.Principal, KindGroup, true)
	}

	// Appartenance directe.
	for _, g := range snap.Groups {
		gs := g.SID.String()
		for _, dn := range g.Members {
			if ms, ok := d.resolveDN(dn); ok {
				d.link(gs, ms)
			}
		}
	}
	if !d.domain.IsZero() {
		for ms, rid := range primary {
			if rid != 0 {
				d.link(d.domain.WithRID(rid).String(), ms)
			}
		}
	}
	d.classify()
	return d
}

func (d *Directory) add(p *Principal) {
	if old, ok := d.bySID[p.SID]; ok && old.Kind != KindWellKnown {
		return
	}
	if old, ok := d.bySID[p.SID]; ok && p.Name == "" {
		p.Name = old.Name
	}
	d.bySID[p.SID] = p
	if p.DN != "" {
		d.byDN[strings.ToLower(p.DN)] = p.SID
	}
}

func (d *Directory) addAccount(p model.Principal, kind string, enabled bool) {
	if p.SID.IsZero() {
		return
	}
	name := p.SAMAccountName
	if name == "" {
		name = p.Name
	}
	d.add(&Principal{SID: p.SID.String(), Name: name, DN: p.DN, Kind: kind, Enabled: enabled, sid: p.SID})
}

// resolveDN trouve le SID d'un membre : objet collecté, ou principal étranger
// dont le RDN est le SID.
func (d *Directory) resolveDN(dn string) (string, bool) {
	if s, ok := d.byDN[strings.ToLower(dn)]; ok {
		return s, true
	}
	if !strings.Contains(strings.ToLower(dn), ",cn=foreignsecurityprincipals,") {
		// Membre d'un autre domaine de la forêt, connu par la collecte de forêt.
		if d.forest != nil && d.forest.ctx != nil {
			if sid, ok := d.forest.ctx.byDN[strings.ToLower(dn)]; ok {
				return d.Lookup(winsec.MustParseSIDString(sid)).SID, true
			}
		}
		return "", false
	}
	rdn, _, _ := strings.Cut(dn, ",")
	if len(rdn) < 4 || !strings.EqualFold(rdn[:3], "CN=") {
		return "", false
	}
	sid, err := winsec.ParseSIDString(rdn[3:])
	if err != nil {
		return "", false
	}
	p := d.Lookup(sid)
	if p.DN == "" {
		p.DN = dn
	}
	return p.SID, true
}

func (d *Directory) link(group, member string) {
	if group == member {
		return
	}
	d.members[group] = append(d.members[group], member)
	d.memberOf[member] = append(d.memberOf[member], group)
	if _, ok := d.bySID[group]; !ok {
		d.Lookup(winsec.MustParseSIDString(group))
	}
}

// Lookup renvoie le principal d'un SID, en le créant (nature « unknown ») s'il
// n'a pas été collecté. Le résultat n'est jamais nil.
func (d *Directory) Lookup(sid winsec.SID) *Principal {
	key := sid.String()
	if p, ok := d.bySID[key]; ok {
		return p
	}
	p := &Principal{SID: key, Name: key, Kind: KindUnknown, sid: sid}
	if d.isDomainRID(sid, broadRIDs...) {
		p.LowPrivileged = true
	}
	if d.isDomainRID(sid, privilegedRIDs...) || d.forest.isForestAdmin(sid) {
		p.Privileged = true
	}
	if dom := d.forest.domainOf(sid); dom != "" {
		p.Domain = dom
		if fp, ok := d.forest.ctx.principal(key); ok {
			p.Name, p.Kind, p.DN, p.Enabled, p.HomePrivileged = fp.name, fp.kind, fp.dn, fp.enabled, fp.homePrivileged
			if p.DN != "" {
				d.byDN[strings.ToLower(p.DN)] = key
			}
		}
	}
	d.bySID[key] = p
	return p
}

func (d *Directory) isDomainRID(sid winsec.SID, rids ...uint32) bool {
	dom, ok := sid.Domain()
	if !ok || d.domain.IsZero() || !dom.Equal(d.domain) {
		return false
	}
	for _, r := range rids {
		if sid.RID() == r {
			return true
		}
	}
	return false
}

// GroupsOf renvoie tous les groupes dont le SID est membre, directement ou non.
func (d *Directory) GroupsOf(sid string) []string {
	if g, ok := d.groupsMemo[sid]; ok {
		return g
	}
	seen := map[string]bool{sid: true}
	queue := []string{sid}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, g := range d.memberOf[cur] {
			if !seen[g] {
				seen[g] = true
				out = append(out, g)
				queue = append(queue, g)
			}
		}
	}
	sort.Strings(out)
	d.groupsMemo[sid] = out
	return out
}

// Token renvoie l'ensemble des SID portés par le jeton d'un membre du principal
// donné : le SID lui-même, ses groupes transitifs et les SID implicites d'une
// session authentifiée. Everyone et ANONYMOUS LOGON ne reçoivent pas les SID
// d'utilisateur authentifié.
func (d *Directory) Token(sid winsec.SID) map[string]bool {
	base := []string{sid.String(), sidEveryone.String()}
	if !sid.Equal(sidEveryone) && !sid.Equal(sidAnonymous) {
		base = append(base, sidAuthenticated.String(), sidThisOrganization.String())
	}
	tok := map[string]bool{}
	for _, b := range base {
		tok[b] = true
		for _, g := range d.GroupsOf(b) {
			tok[g] = true
		}
	}
	return tok
}

// classify marque les principaux privilégiés et ouverts à tous.
func (d *Directory) classify() {
	var priv, broad []string
	priv = append(priv, privilegedFixed...)
	broad = append(broad, broadFixed...)
	if !d.domain.IsZero() {
		for _, r := range privilegedRIDs {
			priv = append(priv, d.domain.WithRID(r).String())
		}
		for _, r := range broadRIDs {
			broad = append(broad, d.domain.WithRID(r).String())
		}
	}
	// Groupes de la forêt (domaine racine) : Tier 0 de chaque domaine.
	if d.forest != nil && !d.forest.root.IsZero() {
		for _, r := range forestAdminRIDs {
			priv = append(priv, d.forest.root.WithRID(r).String())
		}
	}
	// Privilégié : un groupe tier 0, un de ses membres (même indirect), un compte tier 0.
	privSet := map[string]bool{}
	for _, s := range priv {
		privSet[s] = true
	}
	for sid, p := range d.bySID {
		if privSet[sid] {
			p.Privileged = true
			continue
		}
		for _, g := range d.GroupsOf(sid) {
			if privSet[g] {
				p.Privileged = true
				break
			}
		}
	}
	// Ouvert à tous : les groupes larges et tout groupe qui en contient un.
	for _, s := range broad {
		d.Lookup(winsec.MustParseSIDString(s)).LowPrivileged = true
		for _, g := range d.GroupsOf(s) {
			d.Lookup(winsec.MustParseSIDString(g)).LowPrivileged = true
		}
	}
}

// Principals renvoie tous les principaux, triés par SID.
func (d *Directory) Principals() []*Principal {
	out := make([]*Principal, 0, len(d.bySID))
	for _, p := range d.bySID {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SID < out[j].SID })
	return out
}

// isPlaceholder indique un SID qui n'a de sens que dans une ACE héritable ou
// relative à l'objet (CREATOR OWNER, SELF) : il ne désigne aucun attaquant.
func isPlaceholder(sid winsec.SID) bool {
	return sid.Equal(sidCreatorOwner) || sid.Equal(sidSelf) || sid.Equal(winsec.OwnerRightsSID)
}

// ResolveMember renvoie le SID désigné par le DN d'un membre de groupe
// (objet collecté, principal étranger, ou membre d'un autre domaine connu par
// la collecte de forêt). Faux si le DN n'est pas résolu.
func (d *Directory) ResolveMember(dn string) (string, bool) { return d.resolveDN(dn) }
