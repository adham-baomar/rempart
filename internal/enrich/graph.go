// internal/enrich/graph.go
//
// Graphe des chemins vers le Tier 0 à dessiner (« rempart export --graph ») :
// les mêmes arêtes certaines et les mêmes comptes que Tier0Exposure, réduits
// aux nœuds qui atteignent le Tier 0 et aux nœuds Tier 0 qu'ils atteignent.
package enrich

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// GraphNode est un nœud dessiné.
type GraphNode struct {
	SID   string
	Name  string
	Kind  string
	DN    string
	Tier0 bool
	// Weight : nombre de comptes exposables que ce nœud représente (0 pour un
	// groupe ou un objet, plus de 1 pour des comptes regroupés).
	Weight int
	// Everyone : principal ouvert à tous ; s'il atteint le Tier 0, tous les
	// comptes sont exposés.
	Everyone bool
}

// GraphEdge relie deux nœuds (indices dans Graph.Nodes).
type GraphEdge struct {
	From, To int
	Member   bool
	Tech     string
	Rights   []string
	// Kind : nature de l'arête (droits, appartenance ou arête structurelle).
	Kind string
}

// Graph est le graphe des chemins certains.
type Graph struct {
	Nodes []GraphNode
	Edges []GraphEdge
	// Accounts : comptes actifs non privilégiés du domaine.
	Accounts int
}

// actor : un principal qui peut agir de lui-même.
func actor(kind string) bool {
	switch kind {
	case KindUser, KindComputer, KindGroup, KindWellKnown, KindUnknown:
		return true
	}
	return false
}

// AttackGraph construit le graphe. Les comptes que rien ne contrôle et qui ont
// exactement les mêmes arêtes sont regroupés en un seul nœud.
func (r *Result) AttackGraph() Graph {
	g := r.certainGraph()
	seeds := g.tier0Seeds()
	dist, _ := g.search(seeds, nil)
	isSeed := map[string]bool{}
	for _, s := range seeds {
		isSeed[s] = true
	}
	eligible := func(sid string) bool {
		p := r.Directory.bySID[sid]
		return p != nil && (p.Kind == KindUser || p.Kind == KindComputer) && !p.Privileged && p.Enabled
	}
	out := Graph{}
	for sid := range r.Directory.bySID {
		if eligible(sid) {
			out.Accounts++
		}
	}
	// Arêtes utiles, fusionnées par (source, cible, nature, technique).
	type key struct{ from, to, kind, tech string }
	edges := map[key][]string{}
	// Ne sont dessinés que les chemins qui partent d'un compte ou d'un groupe :
	// une GPO, une UO ou un conteneur que personne ne contrôle atteint le Tier 0
	// par construction, et noierait le graphe.
	var queue []string
	drawn := map[string]bool{}
	for sid := range g.out {
		if p := g.node(sid); p != nil && dist[sid] > 0 && !isSeed[sid] && actor(p.Kind) {
			queue = append(queue, sid)
			drawn[sid] = true
		}
	}
	for len(queue) > 0 {
		sid := queue[0]
		queue = queue[1:]
		for _, e := range g.out[sid] {
			if d, ok := dist[e.to]; ok && d > 0 && !isSeed[e.to] && !drawn[e.to] {
				drawn[e.to] = true
				queue = append(queue, e.to)
			}
		}
	}
	for from, list := range g.out {
		if !drawn[from] {
			continue
		}
		for _, e := range list {
			if _, ok := dist[e.to]; !ok || e.to == from {
				continue
			}
			k := key{from, e.to, e.kind, e.tech}
			edges[k] = append(edges[k], e.rights...)
		}
	}
	incoming := map[string]bool{}
	signature := map[string][]string{}
	for k := range edges {
		incoming[k.to] = true
		signature[k.from] = append(signature[k.from], k.to+"|"+k.kind+"|"+k.tech+"|"+strings.Join(edges[k], ","))
	}
	groups := map[string][]string{}
	for sid, parts := range signature {
		key := sid
		if eligible(sid) && !incoming[sid] {
			slices.Sort(parts)
			key = "*" + strings.Join(parts, ";")
		}
		groups[key] = append(groups[key], sid)
	}
	for sid := range incoming {
		if _, ok := signature[sid]; !ok {
			groups[sid] = []string{sid}
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		sort.Strings(groups[k])
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return groups[keys[i]][0] < groups[keys[j]][0] })

	index := map[string]int{}
	for _, k := range keys {
		members := groups[k]
		sid := members[0]
		n := GraphNode{SID: sid, Name: g.nameOf(sid), Tier0: isSeed[sid]}
		if p := g.node(sid); p != nil {
			n.Kind, n.DN = p.Kind, p.DN
		}
		for _, m := range members {
			index[m] = len(out.Nodes)
			if eligible(m) {
				n.Weight++
			}
		}
		if len(members) > 1 {
			names := make([]string, 0, 3)
			for _, m := range members[:min(3, len(members))] {
				names = append(names, g.nameOf(m))
			}
			n.Name = fmt.Sprintf("%d comptes (%s…)", len(members), strings.Join(names, ", "))
			n.SID, n.DN = "", ""
		}
		n.Everyone = sid == sidEveryone.String() || sid == sidAuthenticated.String() || sid == sidThisOrganization.String()
		out.Nodes = append(out.Nodes, n)
	}
	seen := map[[2]int]map[string]bool{}
	ordered := make([]key, 0, len(edges))
	for k := range edges {
		ordered = append(ordered, k)
	}
	sort.Slice(ordered, func(i, j int) bool {
		a, b := ordered[i], ordered[j]
		return a.from+"|"+a.to+"|"+a.kind+"|"+a.tech < b.from+"|"+b.to+"|"+b.kind+"|"+b.tech
	})
	for _, k := range ordered {
		pair := [2]int{index[k.from], index[k.to]}
		if seen[pair] == nil {
			seen[pair] = map[string]bool{}
		}
		// Des comptes regroupés partagent la même arête.
		if seen[pair][k.kind+"|"+k.tech] {
			continue
		}
		seen[pair][k.kind+"|"+k.tech] = true
		rights := slices.Clone(edges[k])
		slices.Sort(rights)
		out.Edges = append(out.Edges, GraphEdge{From: pair[0], To: pair[1], Member: k.kind == EdgeMember,
			Kind: k.kind, Tech: k.tech, Rights: slices.Compact(rights)})
	}
	return out
}
