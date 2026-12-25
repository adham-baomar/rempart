// internal/enrich/controllers.go
//
// Qui peut prendre le contrôle d'un principal donné, par les chemins certains.
package enrich

import (
	"sort"
	"strings"
)

// Controller est un compte non privilégié qui peut prendre le contrôle d'une
// cible, avec le chemin le plus court (noms, de lui jusqu'à la cible).
type Controller struct {
	Name string   `json:"name"`
	Path []string `json:"path"`
}

// Controllers renvoie, pour le principal sid, les comptes actifs non
// privilégiés qui peuvent en prendre le contrôle, triés par chemin puis nom.
func (r *Result) Controllers(sid string) []Controller {
	g := r.certainGraph()
	dist, next := g.search([]string{sid}, nil)
	var found []string
	for s := range r.Directory.exposed(dist) {
		if s != sid {
			found = append(found, s)
		}
	}
	sort.Slice(found, func(i, j int) bool {
		a, b := found[i], found[j]
		if (dist[a] == 0) != (dist[b] == 0) {
			return dist[a] != 0
		}
		if dist[a] != dist[b] {
			return dist[a] < dist[b]
		}
		return strings.ToLower(g.nameOf(a)) < strings.ToLower(g.nameOf(b))
	})
	var out []Controller
	for _, s := range found {
		c := Controller{Name: g.nameOf(s), Path: []string{g.nameOf(s)}}
		for at := s; at != sid; {
			e, ok := next[at]
			if !ok {
				// Exposé parce qu'un principal ouvert à tous atteint la cible.
				c.Path = append(c.Path, "tout utilisateur authentifié", g.nameOf(sid))
				break
			}
			at = e.to
			c.Path = append(c.Path, g.nameOf(at))
		}
		out = append(out, c)
	}
	return out
}
