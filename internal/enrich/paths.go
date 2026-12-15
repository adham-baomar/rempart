// internal/enrich/paths.go
//
// Chemins de contrôle vers le Tier 0 (collection control_paths) : à partir des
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
	// Privileged vaut toujours vrai : le chemin met un objet Tier 0 en jeu
	// (pondération Tier 0 du score).
	Privileged bool `json:"tier0Target" expr:"tier0Target"`
}

type pathEdge struct {
	to     string
	rights []string
	kind   string // EdgeRights, EdgeMember ou arête structurelle
}

// ControlPaths calcule les chemins à partir des arêtes de contrôle.
func (d *Directory) ControlPaths(edges []ControlEdge) []ControlPath {
	out := map[string][]pathEdge{}
	rev := map[string][]string{}
	sources := map[string]bool{}
	// nodes : nœuds absents de l'annuaire (conteneurs, GPO, AdminSDHolder).
	nodes := map[string]*Principal{}
	add := func(from, to string, rights []string, kind string) {
		out[from] = append(out[from], pathEdge{to: to, rights: rights, kind: kind})
		rev[to] = append(rev[to], from)
	}
	for _, e := range edges {
		for _, p := range []*Principal{e.Trustee, e.Target} {
			if _, ok := d.bySID[p.SID]; !ok {
				nodes[p.SID] = p
			}
		}
		add(e.Trustee.SID, e.Target.SID, e.Rights, e.Kind)
		if e.Kind == EdgeRights {
			sources[e.Trustee.SID] = true
		}
	}
	for member, groups := range d.memberOf {
		for _, g := range groups {
			add(member, g, nil, EdgeMember)
		}
	}
	node := func(sid string) *Principal {
		if p := d.bySID[sid]; p != nil {
			return p
		}
		return nodes[sid]
	}
	nameOf := func(sid string) string {
		if p := node(sid); p != nil {
			return p.Name
		}
		return sid
	}

	// Parcours à rebours depuis les nœuds Tier 0.
	next := map[string]pathEdge{}
	dist := map[string]int{}
	var queue []string
	for sid, p := range d.bySID {
		if p.Privileged || forestTier0(p.sid) {
			dist[sid] = 0
			queue = append(queue, sid)
		}
	}
	for sid, p := range nodes {
		if p.Privileged {
			dist[sid] = 0
			queue = append(queue, sid)
		}
	}
	sort.Strings(queue)
	for k := range rev {
		sort.Strings(rev[k])
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if dist[v] >= MaxPathSteps {
			continue
		}
		for _, u := range rev[v] {
			if _, seen := dist[u]; seen {
				continue
			}
			// Arête u -> v choisie : la première dans l'ordre stable.
			var chosen *pathEdge
			for i := range out[u] {
				if out[u][i].to == v {
					chosen = &out[u][i]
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

	var paths []ControlPath
	for sid := range sources {
		if dist[sid] == 0 { // non atteint (0 = absent ou Tier 0)
			continue
		}
		src := d.bySID[sid]
		if src == nil || src.Privileged {
			continue
		}
		cp := ControlPath{
			Name: src.Name, SourceSID: src.SID, SourceKind: src.Kind, SourceDN: src.DN, Enabled: src.Enabled,
			OpenToAll: src.LowPrivileged, Privileged: true, Steps: []string{}, Rights: []string{},
		}
		cur := sid
		rightsSteps, memberSteps := 0, 0
		for i := 0; i < MaxPathSteps && dist[cur] > 0; i++ {
			e := next[cur]
			from, to := nameOf(cur), nameOf(e.to)
			switch e.kind {
			case EdgeMember:
				memberSteps++
				cp.Steps = append(cp.Steps, from+" est membre de "+to)
			case EdgeInherit:
				cp.Steps = append(cp.Steps, to+" hérite des ACL de "+from)
			case EdgeGPO:
				cp.Steps = append(cp.Steps, "la GPO « "+from+" » s'applique à "+to)
			case EdgeGPLink:
				cp.Steps = append(cp.Steps, "une GPO liée à "+from+" s'appliquerait à "+to)
			case EdgeImplies:
				// Contrôle total d'une UO => liaison de GPO : pas un pas distinct.
			default:
				rightsSteps++
				if cp.FirstTarget == "" {
					cp.FirstTarget = to
					if tp := node(e.to); tp != nil {
						cp.FirstTargetDN = tp.DN
					}
				}
				cp.Steps = append(cp.Steps, from+" : "+strings.Join(e.rights, ", ")+" sur "+to)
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
		tp := node(cur)
		cp.Target, cp.TargetKind = nameOf(cur), ""
		if tp != nil {
			cp.TargetKind, cp.TargetDN = tp.Kind, tp.DN
		}
		cp.Length = len(cp.Steps)
		// Direct : un seul droit abusé, sans passer par un groupe (les pas
		// d'héritage ou de GPO qui suivent ne font que le propager).
		cp.Direct = rightsSteps == 1 && memberSteps == 0
		cp.DCSync = cp.TargetKind == KindDomain && contains(cp.LastRights, CtlDCSync)
		if cp.LastRights == nil {
			cp.LastRights = []string{}
		}
		sort.Strings(cp.Rights)
		paths = append(paths, cp)
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].Length != paths[j].Length {
			return paths[i].Length < paths[j].Length
		}
		return paths[i].Name < paths[j].Name
	})
	return paths
}
