// internal/report/attackpaths.go
//
// Chemins d'attaque vers le Tier 0 (v2.0-beta) : mesure « pas jusqu'au Tier 0 »
// et chemins affichés de bout en bout (JSON : attack_paths, HTML : section
// « Chemins d'attaque vers le Tier 0 »).
//
// La section réunit les chemins de contrôle ACL (control_paths) et les chemins
// multi-sauts (attack_paths : délégations Kerberos, AD CS,
// administrateurs locaux imposés par GPO). Pour chaque
// principal on garde le plus court chemin certain ; un chemin conditionnel
// n'est retenu que si le principal n'en a pas de certain. La mesure
// « pas jusqu'au Tier 0 » est le nombre de pas de ce chemin.
package report

import (
	"sort"
	"strconv"

	"github.com/adham-baomar/rempart/internal/enrich"
)

// MaxReportedPaths borne le nombre de chemins détaillés dans le rapport.
const MaxReportedPaths = 100

// AttackPaths résume les chemins d'attaque d'un domaine.
type AttackPaths struct {
	// Total : principaux avec un chemin vers le Tier 0 ; Certain et
	// Conditional les répartissent (un chemin conditionnel dépend d'une
	// condition non vérifiée par la collecte et ne compte pas dans le score).
	Total       int `json:"total"`
	Certain     int `json:"certain"`
	Conditional int `json:"conditional"`
	// MinHops : plus court chemin (0 sans chemin) ; ByHops : nombre de
	// principaux par nombre de pas ; ByTechnique : par technique employée
	// (acl, rbcd, constrained, unconstrained, adcs, localadmin).
	MinHops     int            `json:"min_hops"`
	ByHops      map[string]int `json:"by_hops"`
	ByTechnique map[string]int `json:"by_technique"`
	// OpenToAll : chemins ouverts à tous les utilisateurs.
	OpenToAll int          `json:"open_to_all"`
	Truncated int          `json:"truncated"` // chemins non détaillés (au-delà de MaxReportedPaths)
	Paths     []AttackPath `json:"paths"`
}

// AttackPath est un chemin d'un principal vers le Tier 0.
type AttackPath struct {
	Source      string   `json:"source"`
	SourceKind  string   `json:"source_kind"`
	SourceDN    string   `json:"source_dn,omitempty"`
	OpenToAll   bool     `json:"open_to_all"`
	Target      string   `json:"target"`
	Hops        int      `json:"hops"`
	Conditional bool     `json:"conditional"`
	Techniques  []string `json:"techniques"`
	// Conditions : ce qui rend le chemin conditionnel.
	Conditions []string `json:"conditions"`
	// Chain : le chemin de bout en bout, un élément par pas.
	Chain []Hop `json:"chain"`
}

// Hop est un pas d'un chemin.
type Hop struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Kind        string `json:"kind"` // rights, member, inherit, gpo, gplink
	Via         string `json:"via,omitempty"`
	Technique   string `json:"technique,omitempty"`
	Conditional bool   `json:"conditional,omitempty"`
	// CutOn : DN du modèle de certificat ou de l'autorité sur lequel retirer
	// les droits de From ferme ce pas (technique adcs).
	CutOn string `json:"cut_on,omitempty"`
}

// AttackPathsOf construit la section à partir de l'enrichissement ; nil sans
// aucun chemin (le rapport reste alors identique à celui des versions antérieures).
func AttackPathsOf(er *enrich.Result) *AttackPaths {
	if er == nil {
		return nil
	}
	best := map[string]enrich.ControlPath{}
	consider := func(p enrich.ControlPath) {
		cur, ok := best[p.SourceSID]
		switch {
		case !ok,
			cur.Conditional && !p.Conditional,
			cur.Conditional == p.Conditional && p.Length < cur.Length:
			best[p.SourceSID] = p
		}
	}
	for _, p := range er.ControlPaths {
		consider(p)
	}
	for _, p := range er.AttackPaths {
		consider(p)
	}
	if len(best) == 0 {
		return nil
	}
	ps := make([]enrich.ControlPath, 0, len(best))
	for _, p := range best {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		switch {
		case a.Conditional != b.Conditional:
			return !a.Conditional
		case a.Length != b.Length:
			return a.Length < b.Length
		case a.OpenToAll != b.OpenToAll:
			return a.OpenToAll
		case a.Name != b.Name:
			return a.Name < b.Name
		}
		return a.SourceSID < b.SourceSID
	})

	out := &AttackPaths{Total: len(ps), ByHops: map[string]int{}, ByTechnique: map[string]int{}, Paths: []AttackPath{}}
	for i, p := range ps {
		if p.Conditional {
			out.Conditional++
		} else {
			out.Certain++
		}
		if p.OpenToAll {
			out.OpenToAll++
		}
		if out.MinHops == 0 || p.Length < out.MinHops {
			out.MinHops = p.Length
		}
		out.ByHops[strconv.Itoa(p.Length)]++
		techs := p.Techniques
		if len(techs) == 0 {
			techs = []string{"acl"}
		}
		for _, t := range techs {
			out.ByTechnique[t]++
		}
		if i >= MaxReportedPaths {
			out.Truncated++
			continue
		}
		ap := AttackPath{Source: p.Name, SourceKind: p.SourceKind, SourceDN: p.SourceDN, OpenToAll: p.OpenToAll,
			Target: p.Target, Hops: p.Length, Conditional: p.Conditional,
			Techniques: append([]string{}, techs...), Conditions: nonNil(p.ConditionalNotes), Chain: make([]Hop, 0, len(p.Chain))}
		for _, h := range p.Chain {
			ap.Chain = append(ap.Chain, Hop{From: h.From, To: h.To, Kind: h.Kind, Via: h.Via, Technique: h.Tech, Conditional: h.Conditional, CutOn: h.CutOn})
		}
		out.Paths = append(out.Paths, ap)
	}
	return out
}

// HopKeys renvoie les clés de ByHops triées par nombre de pas croissant.
func (a *AttackPaths) HopKeys() []string {
	keys := make([]string, 0, len(a.ByHops))
	for k := range a.ByHops {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		x, _ := strconv.Atoi(keys[i])
		y, _ := strconv.Atoi(keys[j])
		return x < y
	})
	return keys
}

// TechniqueKeys renvoie les techniques triées par nom.
func (a *AttackPaths) TechniqueKeys() []string {
	keys := make([]string, 0, len(a.ByTechnique))
	for k := range a.ByTechnique {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
