// internal/app/run.go
//
// Analyse d'un fichier lu : un domaine, ou toute une forêt.
package app

import (
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
)

// Forest analyse chaque domaine d'une collecte de forêt puis construit le
// rapport de forêt (domaine le plus faible, constats AD CS communs).
func Forest(b *model.ForestBundle, ses *Session, opts enrich.Options, version string) (*report.ForestReport, []Analysis) {
	results := make([]Analysis, 0, len(b.Domains))
	reports := make([]*report.Report, 0, len(b.Domains))
	for _, snap := range b.Domains {
		a := Analyze(snap, ses.Engine, opts, ses.Exceptions, true, version)
		a.Report.Provenance = ses.Provenance
		results = append(results, a)
		reports = append(reports, a.Report)
	}
	fr := report.BuildForest(b, reports, version, time.Now())
	fr.Provenance = ses.Provenance
	if ses.Exceptions != nil {
		var names []string
		var per []*exceptions.Applied
		for _, a := range results {
			names = append(names, a.Snapshot.Domain.DNSName)
			per = append(per, a.Applied)
		}
		fr.Forest.Warnings = append(fr.Forest.Warnings, ses.Exceptions.Set.ForestWarnings(names, per)...)
	}
	return fr, results
}

// Outcome est le résultat d'une analyse : Domain ou Forest est rempli.
type Outcome struct {
	Domain  *Analysis
	Forest  *report.ForestReport
	Domains []Analysis // domaines d'une forêt
}

// Run analyse un fichier lu comme « rempart analyze » : toute la forêt si la
// collecte en contient une et que domain est vide, sinon le domaine choisi,
// avec sa synthèse COMEX.
func Run(in model.Input, domain string, ses *Session, version string) (Outcome, error) {
	opts := ses.Options
	if in.Forest != nil {
		// Résolution des comptes des autres domaines (règles inter-domaines).
		opts.Forest = enrich.NewForestContext(in.Forest)
	}
	if in.Forest != nil && domain == "" {
		if len(opts.Tier0OUs)+len(opts.Tier1OUs)+len(opts.Tier2OUs) > 0 {
			return Outcome{}, Invalid("--tier0-ou, --tier1-ou et --tier2-ou portent sur un seul domaine : ajouter --domain")
		}
		fr, results := Forest(in.Forest, ses, opts, version)
		return Outcome{Forest: fr, Domains: results}, nil
	}
	snap, err := in.Select(domain)
	if err != nil {
		return Outcome{}, &InputError{Err: err}
	}
	a := Analyze(snap, ses.Engine, opts, ses.Exceptions, false, version)
	a.Report.Provenance = ses.Provenance
	// En dernier : le calcul des coupures modifie le snapshot en mémoire.
	a.Report.Executive = Executive(a, ses.Engine, opts, version)
	return Outcome{Domain: &a}, nil
}
