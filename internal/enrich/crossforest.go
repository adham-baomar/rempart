// internal/enrich/crossforest.go
//
// Interrogation du graphe d'un domaine depuis l'extérieur : « rempart merge »
// (v2.1) enchaîne les graphes de deux forêts par les principaux de l'une
// présents dans l'annuaire de l'autre.
package enrich

import (
	"sort"
	"strings"
)

// PathView est le graphe d'un domaine (ACL, appartenances et arêtes hors ACL),
// construit une fois pour plusieurs recherches. Les chemins certains sont
// préférés aux chemins conditionnels.
type PathView struct {
	d            *Directory
	certain, all *pathGraph
}

// NewPathView construit la vue ; nil si le domaine n'a pas été enrichi.
func NewPathView(r *Result) *PathView {
	if r == nil || r.Directory == nil {
		return nil
	}
	edges := append(append([]ControlEdge(nil), r.ControlEdges...), r.HopEdges...)
	var certain []ControlEdge
	for _, e := range edges {
		if !e.Conditional {
			certain = append(certain, e)
		}
	}
	return &PathView{d: r.Directory, certain: r.Directory.newPathGraph(certain), all: r.Directory.newPathGraph(edges)}
}

// Principal renvoie le principal d'un SID s'il est connu du domaine, sans le
// créer.
func (v *PathView) Principal(sid string) *Principal { return v.d.bySID[sid] }

// ForeignSIDs renvoie les SID du domaine de SID domainSID qui ont un droit ou
// une appartenance ici.
func (v *PathView) ForeignSIDs(domainSID string) []string {
	var out []string
	for sid := range v.all.out {
		if i := strings.LastIndexByte(sid, '-'); i > 0 && sid[:i] == domainSID {
			out = append(out, sid)
		}
	}
	sort.Strings(out)
	return out
}

// ReachTier0 indique si sid atteint le Tier 0 du domaine. Un principal déjà
// privilégié donne un chemin de longueur nulle.
func (v *PathView) ReachTier0(sid string) (ControlPath, bool) {
	p := v.d.bySID[sid]
	if p == nil {
		return ControlPath{}, false
	}
	if p.Privileged {
		return ControlPath{Name: p.Name, SourceSID: sid}, true
	}
	for _, g := range []*pathGraph{v.certain, v.all} {
		dist, next := g.search(g.tier0Seeds(), nil)
		if dist[sid] > 0 {
			return g.path(p, dist, next), true
		}
	}
	return ControlPath{}, false
}

// Controllers renvoie les principaux non privilégiés qui peuvent agir en tant
// que sid par un droit abusable, avec leur chemin.
func (v *PathView) Controllers(sid string) []ControlPath {
	if v.d.bySID[sid] == nil {
		return nil
	}
	var out []ControlPath
	seen := map[string]bool{sid: true}
	for _, g := range []*pathGraph{v.certain, v.all} {
		dist, next := g.search([]string{sid}, func(s string) bool { p := g.node(s); return p != nil && p.Privileged })
		for source := range g.sources {
			src := v.d.bySID[source]
			if seen[source] || dist[source] == 0 || src == nil || src.Privileged {
				continue
			}
			seen[source] = true
			out = append(out, g.path(src, dist, next))
		}
	}
	sortPaths(out)
	return out
}

// Members renvoie les noms des membres non privilégiés d'un groupe, directs ou
// non, triés.
func (v *PathView) Members(sid string) []string {
	var out []string
	seen := map[string]bool{sid: true}
	queue := []string{sid}
	for len(queue) > 0 {
		for _, m := range v.d.members[queue[0]] {
			if seen[m] {
				continue
			}
			seen[m] = true
			queue = append(queue, m)
			if p := v.d.bySID[m]; p != nil && !p.Privileged && p.Kind != KindGroup {
				out = append(out, p.Name)
			}
		}
		queue = queue[1:]
	}
	sort.Strings(out)
	return out
}

// PrivilegedDomainGroups renvoie les groupes privilégiés du domaine domainSID
// dont le RID est au moins 1000 : un historique de SID forgé peut les désigner
// à travers une approbation de forêt, contrairement aux groupes intégrés.
func (v *PathView) PrivilegedDomainGroups(domainSID string) []string {
	var out []string
	for sid, p := range v.d.bySID {
		if !p.Privileged || p.Kind != KindGroup || !strings.HasPrefix(sid, domainSID+"-") {
			continue
		}
		if p.sid.RID() >= 1000 {
			out = append(out, p.Name)
		}
	}
	sort.Strings(out)
	return out
}
