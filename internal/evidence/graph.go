// internal/evidence/graph.go
//
// Graphe interactif hors ligne : un seul fichier HTML, sans ressource externe.
// Un clic sur un lien le coupe à l'écran et recompte les comptes exposés. Le
// score exact reste celui de « rempart simulate », dont la page affiche les
// options.
package evidence

import (
	_ "embed"
	"encoding/json"
	"io"
	"strings"

	"github.com/adham-baomar/rempart/internal/enrich"
)

//go:embed graph.html
var graphPage string

type graphNode struct {
	Name     string `json:"n"`
	Kind     string `json:"k,omitempty"`
	Tier0    bool   `json:"t,omitempty"`
	Weight   int    `json:"w,omitempty"`
	Everyone bool   `json:"e,omitempty"`
}

type graphEdge struct {
	From   int    `json:"f"`
	To     int    `json:"t"`
	Member bool   `json:"m,omitempty"`
	Label  string `json:"l"`
	// Cut : option de « simulate » qui retire le lien (vide : ne se retire pas).
	Cut string `json:"c,omitempty"`
}

type graphData struct {
	Domain   string      `json:"domain"`
	Accounts int         `json:"accounts"`
	MaxSteps int         `json:"maxSteps"`
	Nodes    []graphNode `json:"nodes"`
	Edges    []graphEdge `json:"edges"`
}

func graphOf(domain string, g enrich.Graph) graphData {
	d := graphData{Domain: domain, Accounts: g.Accounts, MaxSteps: enrich.MaxPathSteps,
		Nodes: []graphNode{}, Edges: []graphEdge{}}
	link := map[int]bool{}
	for _, e := range g.Edges {
		if e.Kind == enrich.EdgeImplies {
			link[e.To] = true
		}
	}
	for i, n := range g.Nodes {
		if link[i] {
			n.Kind = "gplink"
		}
		d.Nodes = append(d.Nodes, graphNode{Name: n.Name, Kind: n.Kind, Tier0: n.Tier0, Weight: n.Weight, Everyone: n.Everyone})
	}
	for _, e := range g.Edges {
		from, to := g.Nodes[e.From], g.Nodes[e.To]
		x := graphEdge{From: e.From, To: e.To, Member: e.Member, Label: strings.Join(e.Rights, ", ")}
		switch {
		case e.Member:
			x.Label = "membre de"
			if strings.HasPrefix(from.SID, "S-1-") && strings.HasPrefix(to.SID, "S-1-") {
				x.Cut = "--remove-member " + psQuote(from.SID+">"+to.SID)
			}
		case e.Tech != "":
			x.Label = e.Tech
		case e.Kind == enrich.EdgeImplies:
			x.Label = "peut lier une GPO"
		case e.Kind == enrich.EdgeInherit:
			x.Label = "transmet ses droits"
		case e.Kind == enrich.EdgeGPLink:
			x.Label = "GPO liable"
		case e.Kind == enrich.EdgeGPO:
			x.Label = "s'applique à"
		case e.Kind == enrich.EdgeRights:
			if strings.HasPrefix(from.SID, "S-1-") && to.DN != "" {
				x.Cut = "--remove-ace " + psQuote(from.SID+">"+to.DN)
			}
		}
		if x.Label == "" {
			x.Label = e.Kind
		}
		d.Edges = append(d.Edges, x)
	}
	return d
}

// WriteGraph écrit la page.
func (s *Set) WriteGraph(w io.Writer) error {
	// json.Marshal échappe <, > et & : un nom de l'annuaire ne peut pas fermer
	// la balise qui porte les données.
	data, err := json.Marshal(graphOf(s.Domain, s.graph))
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, strings.Replace(graphPage, "__DATA__", string(data), 1))
	return err
}
