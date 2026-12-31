// internal/app/analyze.go
//
// Analyse d'un domaine : enrichissement, évaluation des règles, rapport,
// conformité et synthèse COMEX.
package app

import (
	"sort"
	"time"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/simulate"
)

// Analysis est le résultat de l'analyse d'un domaine.
type Analysis struct {
	Snapshot *model.Snapshot
	Enriched *enrich.Result
	Findings []rules.Finding
	Report   *report.Report
	// Applied : exceptions appliquées, nil sans fichier d'exceptions.
	Applied *exceptions.Applied
}

// Exceptions est le fichier d'exceptions chargé pour l'analyse.
type Exceptions struct {
	Set    *exceptions.Set
	Source string
	Now    time.Time
}

// Analyze enrichit un snapshot, évalue les règles et construit le rapport.
// exc peut être nil (aucune exception) ; forest : analyse d'une forêt entière ;
// version : version de Rempart écrite dans le rapport.
func Analyze(snap *model.Snapshot, engine *rules.Engine, opts enrich.Options, exc *Exceptions, forest bool, version string) Analysis {
	er := enrich.BuildWith(snap, snap.Meta.StartedAt, opts)
	findings := engine.Run(snap, er)
	SortFindings(findings)
	var applied *exceptions.Applied
	source := ""
	if exc != nil {
		applied = exc.Set.Apply(snap.Domain.DNSName, findings, exc.Now, forest)
		source = exc.Source
	}
	rep := report.BuildWith(snap, findings, version, time.Now(), applied, source)
	rep.Tiering = report.TieringOf(er.Tiering)
	rep.AttackPaths = report.AttackPathsOf(er)
	// La matrice ne dépend que des constats ; une erreur ne peut venir que des
	// fichiers d'exigences embarqués, couverts par les tests.
	if m, err := compliance.EvaluateWith(findings, applied); err == nil {
		rep.Compliance = m
	}
	return Analysis{Snapshot: snap, Enriched: er, Findings: findings, Report: rep, Applied: applied}
}

// executiveCuts borne les coupures de la synthèse COMEX.
const executiveCuts = 4

// Executive calcule l'exposition du Tier 0 et les coupures à proposer dans la
// synthèse. a.Snapshot est modifié quand il existe des chemins : à appeler en
// dernier.
func Executive(a Analysis, engine *rules.Engine, opts enrich.Options, version string) *report.Executive {
	x := &report.Executive{Exposed: len(a.Enriched.Tier0Exposure())}
	if a.Report.AttackPaths == nil {
		return x
	}
	first := true
	plan := simulate.Suggest(a.Snapshot, executiveCuts, func(snap *model.Snapshot) (*enrich.Result, *report.Report) {
		if first {
			first = false
			return a.Enriched, a.Report
		}
		r := Analyze(snap, engine, opts, nil, false, version)
		return r.Enriched, r.Report
	})
	for _, s := range plan.Steps {
		x.Cuts = append(x.Cuts, report.ExecutiveCut{Action: s.Action, Exposed: s.Exposed, Score: s.Score})
	}
	x.PathsLeft = len(plan.Remaining)
	return x
}

var (
	statusRank    = map[string]int{rules.StatusFail: 0, rules.StatusError: 1, rules.StatusNotEvaluated: 2, rules.StatusPass: 3}
	severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
)

// SortFindings : défauts d'abord, par sévérité puis identifiant.
func SortFindings(fs []rules.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if statusRank[a.Status] != statusRank[b.Status] {
			return statusRank[a.Status] < statusRank[b.Status]
		}
		if severityOrder[a.Rule.Severity] != severityOrder[b.Rule.Severity] {
			return severityOrder[a.Rule.Severity] < severityOrder[b.Rule.Severity]
		}
		return a.RuleID < b.RuleID
	})
}
