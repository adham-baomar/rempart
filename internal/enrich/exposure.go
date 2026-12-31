// internal/enrich/exposure.go
//
// Exposition du Tier 0 (simulateur « what-if ») : la liste des comptes non
// privilégiés depuis lesquels le graphe atteint un objet Tier 0. Les chemins
// rapportés (paths.go) ne nomment que les détenteurs d'un droit ; retirer un
// membre d'un groupe qui détient ce droit ne change aucun chemin, mais retire
// bien un compte exposé. C'est ce compte-là que l'exposition compte.
package enrich

// Tier0Exposure renvoie, par SID, les utilisateurs et ordinateurs actifs non
// privilégiés qui peuvent atteindre le Tier 0 par des arêtes certaines
// (ACL, appartenances, héritage, GPO, délégations, AD CS ; les arêtes
// conditionnelles sont écartées, comme dans le score), en MaxPathSteps pas au
// plus. Un chemin détenu par Everyone ou Authenticated Users expose tous les
// comptes.
func (r *Result) Tier0Exposure() map[string]*Principal {
	g := r.certainGraph()
	dist, _ := g.search(g.tier0Seeds(), nil)
	return r.Directory.exposed(dist)
}

func (r *Result) certainGraph() *pathGraph {
	var edges []ControlEdge
	for _, list := range [][]ControlEdge{r.ControlEdges, r.HopEdges} {
		for _, e := range list {
			if !e.Conditional {
				edges = append(edges, e)
			}
		}
	}
	return r.Directory.newPathGraph(edges)
}

func (d *Directory) exposed(dist map[string]int) map[string]*Principal {
	everyone := dist[sidEveryone.String()] > 0 || dist[sidAuthenticated.String()] > 0 ||
		dist[sidThisOrganization.String()] > 0
	out := map[string]*Principal{}
	for sid, p := range d.bySID {
		if (p.Kind != KindUser && p.Kind != KindComputer) || p.Privileged || !p.Enabled {
			continue
		}
		if everyone || dist[sid] > 0 {
			out[sid] = p
		}
	}
	return out
}

// Cut est une coupure envisagée dans le graphe : l'appartenance directe de
// From au groupe To, ou les droits de From sur To.
type Cut struct {
	From, To string // nœuds (PathHop.FromSID, PathHop.ToSID)
	Member   bool
	// Object : ne retirer que les arêtes techniques que ce retrait ferme
	// (PathHop.CutOn) ; vide pour une appartenance ou un droit ACL.
	Object string
}

// Remaining est ce qui atteint encore le Tier 0 une fois la coupure faite.
type Remaining struct {
	Accounts int // comptes exposés (Tier0Exposure)
	Holders  int // détenteurs d'un droit avec un chemin
}

// CutEstimates estime l'effet de chaque retrait pris seul (un retrait ôte une
// ou plusieurs arêtes), sur le graphe des arêtes certaines. C'est un tri
// préalable : les comptes qui changeraient de statut (privilégié ou non) ne
// sont vus que par une analyse complète.
func (r *Result) CutEstimates(removals [][]Cut) []Remaining {
	g := r.certainGraph()
	seeds := g.tier0Seeds()
	out := make([]Remaining, len(removals))
	for i, cuts := range removals {
		saved := map[string][]pathEdge{}
		for _, c := range cuts {
			if _, ok := saved[c.From]; !ok {
				saved[c.From] = g.out[c.From]
			}
			var kept []pathEdge
			for _, e := range g.out[c.From] {
				cut := e.to == c.To && ((c.Member && e.kind == EdgeMember) || (!c.Member && e.kind == EdgeRights))
				if c.Object == "" {
					cut = cut && e.tech == ""
				} else {
					cut = cut && e.cutOn == c.Object
				}
				if !cut {
					kept = append(kept, e)
				}
			}
			g.out[c.From] = kept
		}
		dist, _ := g.search(seeds, nil)
		out[i].Accounts = len(r.Directory.exposed(dist))
		for sid := range g.sources {
			if p := r.Directory.bySID[sid]; dist[sid] > 0 && p != nil && !p.Privileged {
				out[i].Holders++
			}
		}
		for from, edges := range saved {
			g.out[from] = edges
		}
	}
	return out
}
