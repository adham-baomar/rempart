// internal/cli/baseline.go
//
// « rempart analyze --baseline ancien.json » : le rapport HTML affiche la
// tendance par rapport à un rapport JSON antérieur (même domaine ou même
// forêt) : flèche par règle et par exigence, score avant/après (mesuré et avec
// exceptions), défauts apparus et corrigés. Sans --baseline, rien ne change ;
// le rapport JSON, le SARIF et les CSV ne dépendent jamais de la baseline.
package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/adham-baomar/rempart/internal/report"
)

// loadBaseline lit la baseline avant toute analyse : une erreur d'usage ne doit
// pas arriver après un long traitement.
func loadBaseline(path string) (*report.AnyReport, error) {
	if path == "" {
		return nil, nil
	}
	r, err := readReportFile(path)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// baselineDomain choisit le rapport de domaine de la baseline à comparer au
// domaine analysé : la baseline d'un domaine, ou le domaine de même nom d'une
// baseline de forêt.
func baselineDomain(b *report.AnyReport, dns string) (*report.Report, error) {
	if b.Domain != nil {
		return b.Domain, nil
	}
	for _, r := range b.Forest.Domains {
		if strings.EqualFold(r.Domain.DNSName, dns) {
			return r, nil
		}
	}
	return nil, newUsageError("--baseline : la forêt de la baseline ne contient pas le domaine %s", dns)
}

// attachDomainBaseline calcule la tendance d'un rapport de domaine.
func attachDomainBaseline(rep *report.Report, b *report.AnyReport, warn io.Writer) (*report.Diff, error) {
	old, err := baselineDomain(b, rep.Domain.DNSName)
	if err != nil {
		return nil, err
	}
	warnIfNotOlder(warn, old.Collection.StartedAt.Before(rep.Collection.StartedAt))
	d, err := rep.AttachTrend(old, false)
	if err != nil {
		return nil, baselineError(err)
	}
	return d, nil
}

// attachForestBaseline calcule la tendance d'un rapport de forêt.
func attachForestBaseline(fr *report.ForestReport, b *report.AnyReport, warn io.Writer) (*report.ForestDiff, error) {
	if b.Forest == nil {
		return nil, newUsageError("--baseline : la baseline est un rapport de domaine, l'analyse porte sur une forêt (ajouter --domain pour analyser un seul domaine, ou donner un rapport de forêt)")
	}
	warnIfNotOlder(warn, b.Forest.Forest.CollectedAt.Before(fr.Forest.CollectedAt))
	d, err := fr.AttachTrend(b.Forest, false)
	if err != nil {
		return nil, baselineError(err)
	}
	return d, nil
}

func baselineError(err error) error {
	return newUsageError("--baseline : %v", err)
}

func warnIfNotOlder(w io.Writer, older bool) {
	if !older {
		fmt.Fprintln(w, "rempart : attention, la baseline n'est pas plus ancienne que cette collecte : la tendance est calculée quand même")
	}
}

// printTrend résume la tendance en sortie texte.
func printTrend(w io.Writer, d *report.Diff) {
	fmt.Fprintf(w, "Tendance depuis l'audit du %s : score mesuré %.1f -> %.1f (%+.1f), niveau %d -> %d", d.Old.CollectedAt.Local().Format("02/01/2006"),
		d.Old.Score, d.New.Score, d.ScoreDelta, d.Old.Level, d.New.Level)
	if d.ScoreWithExceptionsDelta != nil {
		fmt.Fprintf(w, ", avec exceptions %+.1f", *d.ScoreWithExceptionsDelta)
	}
	fmt.Fprintf(w, "\n  %d défaut(s) apparu(s), %d aggravé(s), %d corrigé(s), %d amélioré(s)",
		d.Counts[report.ChangeNewFailure], d.Counts[report.ChangeWorsened]+d.Counts[report.ChangeMixed], d.Counts[report.ChangeFixed], d.Counts[report.ChangeImproved])
	if d.RequirementsCompared {
		c := d.RequirementCounts
		fmt.Fprintf(w, " ; exigences : %d passée(s) en défaut, %d corrigée(s), %d acceptée(s), %d acceptation(s) perdue(s)",
			c[report.ReqNewFailure], c[report.ReqFixed], c[report.ReqAccepted], c[report.ReqExpired])
	}
	fmt.Fprintln(w)
}

func printForestTrend(w io.Writer, d *report.ForestDiff) {
	fmt.Fprintf(w, "Tendance de la forêt depuis l'audit du %s : score %.1f -> %.1f (%+.1f), niveau %d -> %d\n",
		d.Old.CollectedAt.Local().Format("02/01/2006"), d.Old.Score, d.New.Score, d.ScoreDelta, d.Old.Level, d.New.Level)
	nf, no := d.Totals()
	fmt.Fprintf(w, "  %d défaut(s) apparu(s), %d objet(s) nouvellement en défaut (détail par domaine dans le rapport HTML ou « rempart diff »)\n", nf, no)
}
