// internal/cli/analyze_forest.go
//
// « rempart analyze » sur une collecte de forêt (sans --domain) : chaque
// domaine est analysé comme un snapshot simple, puis le rapport de forêt donne
// le score de la forêt (domaine le plus faible) et regroupe les constats AD CS
// communs à toute la forêt.
package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
)

func analyzeForest(out, warn io.Writer, b *model.ForestBundle, engine *rules.Engine, eopts enrich.Options, files analyzeOutputs, format string, exc *svc.Exceptions, base *report.AnyReport, prov *report.Provenance) error {
	results := make([]svc.Analysis, 0, len(b.Domains))
	reports := make([]*report.Report, 0, len(b.Domains))
	for _, snap := range b.Domains {
		a := svc.Analyze(snap, engine, eopts, exc, true, CurrentBuildInfo().Version)
		a.Report.Provenance = prov
		results = append(results, a)
		reports = append(reports, a.Report)
	}
	fr := report.BuildForest(b, reports, CurrentBuildInfo().Version, time.Now())
	fr.Provenance = prov
	if exc != nil {
		var names []string
		var per []*exceptions.Applied
		for _, a := range results {
			names = append(names, a.Snapshot.Domain.DNSName)
			per = append(per, a.Applied)
		}
		fr.Forest.Warnings = append(fr.Forest.Warnings, exc.Set.ForestWarnings(names, per)...)
	}
	var trend *report.ForestDiff
	if base != nil {
		var err error
		if trend, err = attachForestBaseline(fr, base, warn); err != nil {
			return err
		}
	}
	if err := files.write(nil, fr); err != nil {
		return err
	}
	switch format {
	case "json":
		return fr.WriteJSON(out)
	case "html":
		return fr.WriteHTML(out)
	case "sarif":
		return fr.WriteSARIF(out)
	case "csv":
		return fr.WriteCSV(out, files.csvOpt)
	}

	printForestScore(out, fr)
	printProvenance(out, prov)
	if trend != nil {
		printForestTrend(out, trend)
	}
	for _, a := range results {
		fmt.Fprintf(out, "\n══════ %s ══════\n\n", a.Snapshot.Domain.DNSName)
		printScore(out, a.Report.Score, a.Report.ScoreWithExceptions, a.Findings)
		printTiering(out, a.Enriched.Tiering)
		printFailingFindings(out, a.Snapshot, a.Findings, a.Enriched.Warnings, a.Applied)
	}
	lines := 0
	for _, r := range reports {
		lines += csvRows(r)
	}
	files.print(out, lines, report.MatrixRows(nil, fr))
	return nil
}

// printForestScore affiche le score de la forêt, les domaines et les constats
// communs à la forêt.
func printForestScore(w io.Writer, fr *report.ForestReport) {
	note := ""
	if fr.Score.Indicative {
		note = " (indicatif : " + fr.Score.IndicativeReason + ")"
	}
	fmt.Fprintf(w, "Forêt %s : score %.0f/100, niveau de maturité %d/5, domaine le plus faible %s%s\n",
		fr.Forest.RootDomain, fr.Score.Score, fr.Score.Level, fr.Score.WeakestDomain, note)
	for _, d := range fr.Forest.Domains {
		switch {
		case d.Collected:
			mark := ""
			if d.Indicative {
				mark = " (indicatif)"
			}
			fmt.Fprintf(w, "  %-28s %3.0f/100  niveau %d  %d règle(s) en défaut%s\n", d.DNSName, d.Score, d.Level, d.Failing, mark)
		case d.Disabled:
			fmt.Fprintf(w, "  %-28s désactivé\n", d.DNSName)
		default:
			msg := "non collecté"
			if d.Error != "" {
				msg += " : " + d.Error
			}
			fmt.Fprintf(w, "  %-28s %s\n", d.DNSName, msg)
		}
	}
	if len(fr.ForestWide) > 0 {
		fmt.Fprintln(w, "\nConstats communs à la forêt (AD CS, comptés dans chaque domaine concerné) :")
		for _, f := range fr.ForestWide {
			fmt.Fprintf(w, "  [%s] %s : %s\n", f.Severity, f.RuleID, f.Title)
			for _, m := range f.Matches {
				fmt.Fprintf(w, "    - %s (domaines : %s)\n", strings.Join(strings.Fields(m.Message), " "), strings.Join(m.Domains, ", "))
			}
		}
	}
	for _, msg := range fr.Forest.Warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}

// printFailingFindings affiche le bilan d'un domaine et ses seules règles en
// défaut, non évaluées ou en erreur ; les défauts AD CS renvoient aux
// constats communs.
func printFailingFindings(w io.Writer, snap *model.Snapshot, fs []rules.Finding, warnings []string, acc *exceptions.Applied) {
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Status]++
	}
	fmt.Fprintf(w, "Domaine %s, collecté le %s : %d règles, %d en défaut, %d conformes, %d non évaluées, %d en erreur\n",
		snap.Domain.DNSName, snap.Meta.StartedAt.Format("2006-01-02 15:04"), len(fs),
		counts[rules.StatusFail], counts[rules.StatusPass], counts[rules.StatusNotEvaluated], counts[rules.StatusError])
	for _, f := range fs {
		if f.Status == rules.StatusPass {
			continue
		}
		fmt.Fprintf(w, "\n[%s] %s (%s, %s) : %s\n", statusLabels[f.Status], f.RuleID, f.Rule.Severity,
			strings.ReplaceAll(f.Rule.Category, "_", " "), f.Rule.Title)
		switch {
		case f.Status == rules.StatusFail && report.IsForestWide(f.Rule.Category):
			fmt.Fprintf(w, "  %d objet(s) en défaut sur %d examinés : voir les constats communs à la forêt\n", len(f.Matches), f.Checked)
			if f.Reason != "" {
				fmt.Fprintf(w, "  %s\n", f.Reason)
			}
		case f.Status == rules.StatusFail:
			fmt.Fprintf(w, "  %d objet(s) en défaut sur %d examinés\n", len(f.Matches), f.Checked)
			printMatches(w, f, acc)
			if f.Reason != "" {
				fmt.Fprintf(w, "  %s\n", f.Reason)
			}
			fmt.Fprintf(w, "  Correction : %s\n", strings.Join(strings.Fields(f.Rule.Remediation.Summary), " "))
		default:
			fmt.Fprintf(w, "  %s\n", f.Reason)
		}
	}
	if counts[rules.StatusPass] > 0 {
		fmt.Fprintf(w, "\n%d règle(s) conforme(s) non détaillée(s) (voir --domain %s, -o ou --html)\n", counts[rules.StatusPass], snap.Domain.DNSName)
	}
	printExceptions(w, acc)
	for _, msg := range warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}
