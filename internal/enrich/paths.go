// internal/enrich/paths.go
//
// Chemins de contrôle vers le Tier 0 (collection control_paths) et vers le
// Tier 1 (collection tier1_paths, voir tier1.go) : à partir des
// arêtes de contrôle (controls.go) et des appartenances aux groupes, on cherche
// pour chaque principal non privilégié qui détient un droit abusable le plus
// court chemin vers un objet Tier 0 (compte ou groupe privilégié, DC, domaine).
//
// Sémantique d'un pas :
//   - A --[droits]--> B : A peut agir en tant que B (réinitialiser son mot de
//     passe, lui ajouter une clé, s'ajouter au groupe B, modifier ses ACL…) ;
//   - A --membre de--> G : A dispose des droits de G ;
//   - arêtes structurelles (containers.go) : héritage des ACL d'un conteneur,
//     GPO qui s'applique à un compte, liaison possible d'une GPO à une UO.
//
// Le calcul est un parcours en largeur unique, à rebours depuis l'ensemble des
// nœuds Tier 0 : chaque principal reçoit son plus court chemin en O(V + E).
// Seuls les trustees d'une arête sont rapportés comme sources : un membre d'un
// groupe qui détient un chemin n'est pas répété, le groupe l'est.
package enrich

import (
	"sort"
	"strings"
)

// MaxPathSteps borne la longueur des chemins rapportés.
const MaxPathSteps = 8

// ControlPath est un chemin d'un principal non privilégié vers le Tier 0.
type ControlPath struct {
	Name       string `json:"name" expr:"name"` // principal source
	SourceSID  string `json:"sourceSid" expr:"sourceSid"`
	SourceKind string `json:"sourceKind" expr:"sourceKind"`
	SourceDN   string `json:"sourceDn" expr:"sourceDn"`
	Enabled    bool   `json:"enabled" expr:"enabled"`
	// OpenToAll : la source est un principal ouvert à tous (Domain Users,
	// Authenticated Users, Everyone…) : tout compte du domaine peut suivre le chemin.
	OpenToAll bool `json:"openToAll" expr:"openToAll"`

	Target     string `json:"target" expr:"target"` // objet Tier 0 atteint
	TargetKind string `json:"targetKind" expr:"targetKind"`
	TargetDN   string `json:"targetDn" expr:"targetDn"`
	// FirstTarget / FirstTargetDN : objet sur lequel porte le premier droit
	// abusé (celui qu'il faut corriger en priorité).
	FirstTarget   string   `json:"firstTarget" expr:"firstTarget"`
	FirstTargetDN string   `json:"firstTargetDn" expr:"firstTargetDn"`
	Length        int      `json:"length" expr:"length"`         // nombre de pas
	Direct        bool     `json:"direct" expr:"direct"`         // un seul pas : contrôle direct d'un objet Tier 0
	DCSync        bool     `json:"dcsync" expr:"dcsync"`         // dernier pas : DCSync sur le domaine
	LastRights    []string `json:"lastRights" expr:"lastRights"` // droits du dernier pas
	Steps         []string `json:"steps" expr:"steps"`           // pas lisibles
	Rights        []string `json:"rights" expr:"rights"`         // tous les droits utilisés
	// Privileged : le chemin met un objet Tier 0 en jeu (pondération Tier 0
	// du score). Vrai pour control_paths, faux pour tier1_paths.
	Privileged bool `json:"tier0Target" expr:"tier0Target"`
	// TargetTier : 0 pour un chemin vers le Tier 0, 1 vers le Tier 1.
	TargetTier int `json:"targetTier" expr:"targetTier"`
	// SourceDomain : autre domaine de la forêt dont relève la source (vide
	// sinon) ; SourceForeignAdmin : la source est privilégiée dans ce domaine
	// (administrateurs d'un autre domaine qui contrôlent celui-ci, RMP-ACL-021).
	SourceDomain       string `json:"sourceDomain" expr:"sourceDomain"`
	SourceForeignAdmin bool   `json:"sourceForeignAdmin" expr:"sourceForeignAdmin"`

	// v2.0-beta : chemins multi-sauts (collection attack_paths, hops.go).
	// Techniques : techniques hors ACL utilisées (rbcd, constrained,
	// unconstrained, adcs, localadmin) ; ViaKerberos, ViaADCS et ViaLocalAdmin
	// en sont les regroupements.
	// Conditional : un pas au moins dépend d'une condition non vérifiée
	// (ConditionalNotes). Chain décrit le chemin pas à pas pour le rapport.
	Techniques       []string  `json:"techniques" expr:"techniques"`
	ViaKerberos      bool      `json:"viaKerberos" expr:"viaKerberos"`
	ViaADCS          bool      `json:"viaAdcs" expr:"viaAdcs"`
	ViaLocalAdmin    bool      `json:"viaLocalAdmin" expr:"viaLocalAdmin"`
	Conditional      bool      `json:"conditional" expr:"conditional"`
	ConditionalNotes []string  `json:"conditionalNotes" expr:"conditionalNotes"`
	Chain            []PathHop `json:"chain" expr:"chain"`
}

// PathHop est un pas d'un chemin : From -> To par Via (droit, technique ou
// appartenance). Kind : rights, member, inherit, gpo, gplink.
type PathHop struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Kind        string `json:"kind"`
	Via         string `json:"via,omitempty"`
	Tech        string `json:"tech,omitempty"`
	Conditional bool   `json:"conditional,omitempty"`
	// CutOn : voir ControlEdge.CutOn.
	CutOn string `json:"cutOn,omitempty"`
	// Nœuds du graphe, pour proposer des coupures (simulate --suggest).
	FromSID string `json:"-"`
	ToSID   string `json:"-"`
}

type pathEdge struct {
	to     string
	rights []string
	kind   string // EdgeRights, EdgeMember ou arête structurelle
	tech   string // technique hors ACL (hops.go), vide pour une ACL
	cutOn  string // ControlEdge.CutOn
	cond   bool   // arête conditionnelle
	note   string
}

// pathGraph est le graphe orienté des arêtes de contrôle et d'appartenance,
// partagé par le calcul des chemins vers le Tier 0 et vers le Tier 1.
type pathGraph struct {
	d   *Directory
	out map[string][]pathEdge
	rev map[string][]string
	// sources : trustees d'au moins une arête de droits.
	sources map[string]bool
	// nodes : nœuds absents de l'annuaire (conteneurs, GPO, AdminSDHolder).
	nodes map[string]*Principal
}

func (d *Directory) newPathGraph(edges []ControlEdge) *pathGraph {
	g := &pathGraph{d: d, out: map[string][]pathEdge{}, rev: map[string][]string{},
		sources: map[string]bool{}, nodes: map[string]*Principal{}}
	add := func(from, to string, rights []string, kind string) {
		g.out[from] = append(g.out[from], pathEdge{to: to, rights: rights, kind: kind})
		g.rev[to] = append(g.rev[to], from)
	}
	for _, e := range edges {
		for _, p := range []*Principal{e.Trustee, e.Target} {
			if _, ok := d.bySID[p.SID]; !ok {
				g.nodes[p.SID] = p
			}
		}
		g.out[e.Trustee.SID] = append(g.out[e.Trustee.SID], pathEdge{to: e.Target.SID, rights: e.Rights,
			kind: e.Kind, tech: e.Tech, cutOn: e.CutOn, cond: e.Conditional, note: e.Note})
		g.rev[e.Target.SID] = append(g.rev[e.Target.SID], e.Trustee.SID)
		if e.Kind == EdgeRights {
			g.sources[e.Trustee.SID] = true
		}
	}
	members := make([]string, 0, len(d.memberOf))
	for member := range d.memberOf {
		members = append(members, member)
	}
	sort.Strings(members)
	for _, member := range members {
		for _, grp := range d.memberOf[member] {
			add(member, grp, nil, EdgeMember)
		}
	}
	for k := range g.rev {
		sort.Strings(g.rev[k])
	}
	return g
}

func (g *pathGraph) node(sid string) *Principal {
	if p := g.d.bySID[sid]; p != nil {
		return p
	}
	return g.nodes[sid]
}

func (g *pathGraph) nameOf(sid string) string {
	if p := g.node(sid); p != nil {
		return p.Name
	}
	return sid
}

// tier0Seeds renvoie les nœuds Tier 0 : principaux privilégiés, principaux
// Tier 0 de la forêt, domaine, AdminSDHolder.
func (g *pathGraph) tier0Seeds() []string {
	var seeds []string
	for sid, p := range g.d.bySID {
		if p.Privileged || forestTier0(p.sid) {
			seeds = append(seeds, sid)
		}
	}
	for sid, p := range g.nodes {
		if p.Privileged {
			seeds = append(seeds, sid)
		}
	}
	return seeds
}

// search parcourt le graphe à rebours depuis seeds (distance 0), sur au plus
// MaxPathSteps pas. Un nœud pour lequel stop renvoie vrai n'est ni atteint ni
// traversé. next donne, pour chaque nœud atteint, l'arête qui le rapproche
// d'une cible.
func (g *pathGraph) search(seeds []string, stop func(string) bool) (map[string]int, map[string]pathEdge) {
	next := map[string]pathEdge{}
	dist := map[string]int{}
	queue := append([]string(nil), seeds...)
	sort.Strings(queue)
	for _, s := range queue {
		dist[s] = 0
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if dist[v] >= MaxPathSteps {
			continue
		}
		for _, u := range g.rev[v] {
			if _, seen := dist[u]; seen {
				continue
			}
			if stop != nil && stop(u) {
				continue
			}
			// Arête u -> v choisie : la première dans l'ordre stable.
			var chosen *pathEdge
			for i := range g.out[u] {
				if g.out[u][i].to == v {
					chosen = &g.out[u][i]
					break
				}
			}
			if chosen == nil {
				continue
			}
			dist[u] = dist[v] + 1
			next[u] = *chosen
			queue = append(queue, u)
		}
	}
	return dist, next
}

// path reconstruit le chemin de src jusqu'à sa cible.
func (g *pathGraph) path(src *Principal, dist map[string]int, next map[string]pathEdge) ControlPath {
	cp := ControlPath{
		Name: src.Name, SourceSID: src.SID, SourceKind: src.Kind, SourceDN: src.DN, Enabled: src.Enabled,
		OpenToAll: src.LowPrivileged, Steps: []string{}, Rights: []string{},
		Techniques: []string{}, ConditionalNotes: []string{}, Chain: []PathHop{},
		SourceDomain: src.Domain, SourceForeignAdmin: src.Domain != "" && src.HomePrivileged,
	}
	cur := src.SID
	rightsSteps, memberSteps := 0, 0
	for i := 0; i < MaxPathSteps && dist[cur] > 0; i++ {
		e := next[cur]
		from, to := g.nameOf(cur), g.nameOf(e.to)
		switch e.kind {
		case EdgeMember:
			memberSteps++
			cp.Steps = append(cp.Steps, from+" est membre de "+to)
			cp.Chain = append(cp.Chain, PathHop{From: from, To: to, Kind: "member", FromSID: cur, ToSID: e.to})
		case EdgeInherit:
			cp.Steps = append(cp.Steps, to+" hérite des ACL de "+from)
			cp.Chain = append(cp.Chain, PathHop{From: from, To: to, Kind: "inherit"})
		case EdgeGPO:
			cp.Steps = append(cp.Steps, "la GPO « "+from+" » s'applique à "+to)
			cp.Chain = append(cp.Chain, PathHop{From: from, To: to, Kind: "gpo"})
		case EdgeGPLink:
			cp.Steps = append(cp.Steps, "une GPO liée à "+from+" s'appliquerait à "+to)
			cp.Chain = append(cp.Chain, PathHop{From: from, To: to, Kind: "gplink"})
		case EdgeImplies:
			// Contrôle total d'une UO => liaison de GPO : pas un pas distinct.
		default:
			rightsSteps++
			if cp.FirstTarget == "" {
				cp.FirstTarget = to
				if tp := g.node(e.to); tp != nil {
					cp.FirstTargetDN = tp.DN
				}
			}
			step := from + " : " + strings.Join(e.rights, ", ") + " sur " + to
			if e.cond {
				step += " [conditionnel]"
			}
			cp.Steps = append(cp.Steps, step)
			cp.Chain = append(cp.Chain, PathHop{From: from, To: to, Kind: "rights", Via: strings.Join(e.rights, ", "),
				Tech: e.tech, Conditional: e.cond, CutOn: e.cutOn, FromSID: cur, ToSID: e.to})
			if e.tech != "" && !contains(cp.Techniques, e.tech) {
				cp.Techniques = append(cp.Techniques, e.tech)
			}
			if e.cond {
				cp.Conditional = true
				if e.note != "" && !contains(cp.ConditionalNotes, e.note) {
					cp.ConditionalNotes = append(cp.ConditionalNotes, e.note)
				}
			}
			for _, r := range e.rights {
				if !contains(cp.Rights, r) {
					cp.Rights = append(cp.Rights, r)
				}
			}
		}
		if e.kind != EdgeImplies {
			cp.LastRights = e.rights
		}
		cur = e.to
	}
	tp := g.node(cur)
	cp.Target, cp.TargetKind = g.nameOf(cur), ""
	if tp != nil {
		cp.TargetKind, cp.TargetDN = tp.Kind, tp.DN
	}
	cp.Length = len(cp.Steps)
	sort.Strings(cp.Techniques)
	for _, t := range cp.Techniques {
		switch t {
		case TechADCS:
			cp.ViaADCS = true
		case TechLocalAdmin:
			cp.ViaLocalAdmin = true
		default:
			cp.ViaKerberos = true
		}
	}
	// Direct : un seul droit abusé, sans passer par un groupe (les pas
	// d'héritage ou de GPO qui suivent ne font que le propager). Une
	// appartenance seule (membre direct d'un groupe cible) n'est pas directe.
	cp.Direct = rightsSteps == 1 && memberSteps == 0
	cp.DCSync = cp.TargetKind == KindDomain && contains(cp.LastRights, CtlDCSync)
	if cp.LastRights == nil {
		cp.LastRights = []string{}
	}
	sort.Strings(cp.Rights)
	return cp
}

func sortPaths(paths []ControlPath) {
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Length != paths[j].Length {
			return paths[i].Length < paths[j].Length
		}
		if paths[i].Name != paths[j].Name {
			return paths[i].Name < paths[j].Name
		}
		return paths[i].SourceSID < paths[j].SourceSID
	})
}

// ControlPaths calcule les chemins vers le Tier 0 à partir des arêtes de contrôle.
func (d *Directory) ControlPaths(edges []ControlEdge) []ControlPath {
	g := d.newPathGraph(edges)
	dist, next := g.search(g.tier0Seeds(), nil)
	var paths []ControlPath
	for sid := range g.sources {
		if dist[sid] == 0 { // non atteint (0 = absent ou Tier 0)
			continue
		}
		src := d.bySID[sid]
		if src == nil || src.Privileged {
			continue
		}
		cp := g.path(src, dist, next)
		cp.Privileged = true
		paths = append(paths, cp)
	}
	sortPaths(paths)
	return paths
}
