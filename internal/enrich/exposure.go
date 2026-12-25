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
	d := r.Directory
	var edges []ControlEdge
	for _, list := range [][]ControlEdge{r.ControlEdges, r.HopEdges} {
		for _, e := range list {
			if !e.Conditional {
				edges = append(edges, e)
			}
		}
	}
	g := d.newPathGraph(edges)
	dist, _ := g.search(g.tier0Seeds(), nil)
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
