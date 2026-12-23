// internal/enrich/tier2.go
//
// Chemins vers le Tier 2 (collection tier2_paths) : postes de travail,
// comptes et groupes rangés sous l'UO Tier 2, et GPO liées à ces UO.
//
// Même calcul que pour le Tier 1 (tier1.go) : parcours à rebours depuis les
// objets Tier 2. Pour ne pas répéter une faiblesse, tout ce qui atteint déjà
// le Tier 0 ou le Tier 1 (et tout objet de ces tiers) est exclu : ni source,
// ni étape. Sont rapportés les principaux sans tier (ni privilégiés, ni
// rangés sous une UO de tiering) qui contrôlent un objet Tier 2 — droit sur
// un poste, réinitialisation du mot de passe d'un compte, délégation sur
// l'UO, lecture du mot de passe LAPS, modification d'une GPO liée — et les
// membres sans tier d'un groupe Tier 2. C'est typiquement un groupe
// d'assistance (helpdesk) ou le compte bureautique d'un technicien : il
// administre les postes sans relever du Tier 2.
//
// Sans UO Tier 2 (ou sans collecte des UO), la collection est déclarée
// indisponible.
package enrich

import (
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// Tier2Reason explique pourquoi le Tier 2 ne peut pas être analysé (vide sinon).
func (t *Tiering) Tier2Reason() string {
	switch {
	case t == nil:
		return "tiering non calculé"
	case len(t.Tier2OUs) > 0:
		return ""
	case strings.HasPrefix(t.Tier1Reason, "UO non collectées"):
		return t.Tier1Reason
	}
	return "aucune UO Tier 2 trouvée (nom attendu : T2, Tier 2, Tier2 ou Tier-2) ; préciser --tier2-ou \"<DN>\""
}

// Tier2Paths calcule les chemins des principaux sans tier vers les objets
// Tier 2. tier0Hosts : SID des ordinateurs classés Tier 0 hors UO.
func (d *Directory) Tier2Paths(edges []ControlEdge, t *Tiering, snap *model.Snapshot, tier0Hosts map[string]bool) []ControlPath {
	paths := []ControlPath{}
	if t.Tier2Reason() != "" {
		return paths
	}
	g := d.newPathGraph(edges)
	t0dist, _ := g.search(g.tier0Seeds(), nil)

	// Objets des tiers supérieurs : Tier 0 (atteint le Tier 0, DC, autorités,
	// UO Tier 0) et Tier 1 (UO Tier 1, et ce qui atteint un objet Tier 1).
	isTier0 := func(sid string) bool {
		if _, ok := t0dist[sid]; ok {
			return true
		}
		if tier0Hosts[sid] {
			return true
		}
		p := g.node(sid)
		return p != nil && t.tierOfDN(p.DN) == 0
	}
	upper := func(sid string) bool {
		if isTier0(sid) {
			return true
		}
		p := g.node(sid)
		return p != nil && t.tierOfDN(p.DN) == 1
	}
	var t1seeds []string
	for sid, p := range d.bySID {
		if !isTier0(sid) && t.tierOfDN(p.DN) == 1 {
			t1seeds = append(t1seeds, sid)
		}
	}
	for sid, p := range g.nodes {
		if !isTier0(sid) && t.tierOfDN(p.DN) == 1 {
			t1seeds = append(t1seeds, sid)
		}
	}
	t1dist, _ := g.search(t1seeds, isTier0)
	excluded := func(sid string) bool {
		if upper(sid) {
			return true
		}
		_, ok := t1dist[sid]
		return ok
	}

	tier2GPO := map[string]bool{}
	if cs := snap.Containers; cs != nil {
		for _, c := range cs.Items {
			if c.HasClass("organizationalUnit") && t.tierOfDN(c.DN) == 2 {
				for _, l := range model.ParseGPLink(c.GPLink) {
					if !l.Disabled {
						tier2GPO["gpo:"+strings.ToLower(l.DN)] = true
					}
				}
			}
		}
	}
	isTarget := func(sid string, p *Principal) bool {
		if excluded(sid) {
			return false
		}
		return t.tierOfDN(p.DN) == 2 || tier2GPO[sid]
	}
	var seeds []string
	seedSet := map[string]bool{}
	for sid, p := range d.bySID {
		if isTarget(sid, p) {
			seeds = append(seeds, sid)
			seedSet[sid] = true
		}
	}
	for sid, p := range g.nodes {
		if isTarget(sid, p) {
			seeds = append(seeds, sid)
			seedSet[sid] = true
		}
	}
	dist, next := g.search(seeds, excluded)

	sources := map[string]bool{}
	for sid := range g.sources {
		sources[sid] = true
	}
	for member, groups := range d.memberOf {
		for _, grp := range groups {
			if seedSet[grp] {
				sources[member] = true
			}
		}
	}
	for sid := range sources {
		if dist[sid] == 0 || excluded(sid) {
			continue
		}
		src := d.bySID[sid]
		if src == nil || src.Privileged || t.tierOfDN(src.DN) >= 0 {
			continue
		}
		cp := g.path(src, dist, next)
		cp.TargetTier = 2
		paths = append(paths, cp)
	}
	sortPaths(paths)
	return paths
}
