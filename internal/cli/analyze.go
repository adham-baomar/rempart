// internal/cli/analyze.go
//
// Commande « rempart analyze <snapshot.json> » : enrichit un snapshot, évalue
// les règles (intégrées, plus celles de --rules-dir) et affiche les résultats.
// Aucun accès réseau : l'analyse peut se faire sur un autre poste que la
// collecte. Le score suit docs/PHASE1-ARCHITECTURE.md §5 ; --output écrit le
// rapport JSON complet (schemas/report.schema.json) et --html le rapport HTML
// autonome, --sarif l'export SARIF 2.1.0 et --csv l'export CSV des défauts
// (un objet par ligne). --format choisit ce qui est écrit sur la sortie
// standard.
package cli

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/adham75/rempart/internal/enrich"
	"github.com/adham75/rempart/internal/model"
	"github.com/adham75/rempart/internal/report"
	"github.com/adham75/rempart/internal/rules"
	"github.com/adham75/rempart/internal/scoring"
)

var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

func newAnalyzeCommand(a *app) *cobra.Command {
	var rulesDir, format, output, htmlOut, sarifOut, csvOut, csvDelim string
	var tier0OUs, tier1OUs, tier2OUs []string
	var csvNoBOM bool
	var domain string
	cmd := &cobra.Command{
		Use:   "analyze <snapshot.json>",
		Short: "Évalue les règles sur un snapshot (sans connexion au domaine)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" && format != "html" && format != "sarif" && format != "csv" {
				return newUsageError("--format : text, json, html, sarif ou csv attendu, reçu %q", format)
			}
			outs := []string{output, htmlOut, sarifOut, csvOut}
			for i := range outs {
				for j := i + 1; j < len(outs); j++ {
					if sameFile(outs[i], outs[j]) {
						return newUsageError("--output, --html, --sarif et --csv doivent désigner des fichiers différents")
					}
				}
			}
			delim, err := report.ParseCSVDelimiter(csvDelim)
			if err != nil {
				return newUsageError("--csv-delimiter : %v", err)
			}
			csvOpt := report.CSVOptions{Delimiter: delim, NoBOM: csvNoBOM}
			f, err := os.Open(args[0])
			if err != nil {
				return newUsageError("snapshot illisible : %v", err)
			}
			defer f.Close()
			in, err := model.ReadInput(f)
			if err != nil {
				return err
			}
			snap, err := in.Select(domain)
			if err != nil {
				return newUsageError("%v", err)
			}

			var extra fs.FS
			if rulesDir != "" {
				st, err := os.Stat(rulesDir)
				if err != nil || !st.IsDir() {
					return newUsageError("--rules-dir : répertoire %q introuvable", rulesDir)
				}
				extra = os.DirFS(rulesDir)
			}
			loaded, err := rules.Load(extra)
			if err != nil {
				return err
			}
			engine, err := rules.NewEngine(loaded)
			if err != nil {
				return err
			}
			er := enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{Tier0OUs: tier0OUs, Tier1OUs: tier1OUs, Tier2OUs: tier2OUs})
			findings := engine.Run(snap, er)
			sortFindings(findings)

			rep := report.Build(snap, findings, CurrentBuildInfo().Version, time.Now())
			rep.Tiering = report.TieringOf(er.Tiering)
			if output != "" {
				if err := rep.WriteFile(output); err != nil {
					return err
				}
			}
			if htmlOut != "" {
				if err := rep.WriteHTMLFile(htmlOut); err != nil {
					return err
				}
			}
			if sarifOut != "" {
				if err := rep.WriteSARIFFile(sarifOut); err != nil {
					return err
				}
			}
			if csvOut != "" {
				if err := rep.WriteCSVFile(csvOut, csvOpt); err != nil {
					return err
				}
			}
			out := cmd.OutOrStdout()
			switch format {
			case "json":
				return rep.WriteJSON(out)
			case "html":
				return rep.WriteHTML(out)
			case "sarif":
				return rep.WriteSARIF(out)
			case "csv":
				return rep.WriteCSV(out, csvOpt)
			}
			printScore(out, rep.Score, findings)
			printTiering(out, er.Tiering)
			printFindings(out, snap, findings, er.Warnings)
			if output != "" {
				fmt.Fprintf(out, "\nRapport JSON : %s\n", output)
			}
			if htmlOut != "" {
				fmt.Fprintf(out, "Rapport HTML : %s\n", htmlOut)
			}
			if sarifOut != "" {
				fmt.Fprintf(out, "Export SARIF : %s\n", sarifOut)
			}
			if csvOut != "" {
				fmt.Fprintf(out, "Export CSV : %s (%d ligne(s) de défaut)\n", csvOut, csvRows(rep))
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&domain, "domain", "", "collecte de forêt (--forest) : domaine à analyser")
	fl.StringVar(&rulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires (une règle de même identifiant remplace la règle intégrée)")
	fl.StringVar(&format, "format", "text", "sortie standard : text (lisible), json, html, sarif (rapport complet) ou csv (défauts)")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi le rapport JSON complet dans ce fichier (droits 0600)")
	fl.StringVar(&htmlOut, "html", "", "écrire aussi le rapport HTML autonome dans ce fichier (droits 0600)")
	fl.StringVar(&sarifOut, "sarif", "", "écrire aussi l'export SARIF 2.1.0 dans ce fichier (droits 0600)")
	fl.StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable) ; remplace la détection automatique des UO nommées T1, Tier 1…")
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable) ; remplace la détection automatique des UO nommées T0, Tier 0…")
	fl.StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2, postes de travail (répétable) ; remplace la détection automatique des UO nommées T2, Tier 2…")
	fl.StringVar(&csvOut, "csv", "", "écrire aussi l'export CSV des défauts, un objet par ligne, dans ce fichier (droits 0600)")
	fl.StringVar(&csvDelim, "csv-delimiter", ";", "séparateur CSV : ; (Excel en français), , ou tab")
	fl.BoolVar(&csvNoBOM, "csv-no-bom", false, "ne pas écrire le BOM UTF-8 en tête du CSV (Excel en a besoin pour les accents)")
	return cmd
}

// sortFindings : défauts d'abord, par sévérité puis identifiant.
func sortFindings(fs []rules.Finding) {
	rank := map[string]int{rules.StatusFail: 0, rules.StatusError: 1, rules.StatusNotEvaluated: 2, rules.StatusPass: 3}
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		if severityOrder[a.Rule.Severity] != severityOrder[b.Rule.Severity] {
			return severityOrder[a.Rule.Severity] < severityOrder[b.Rule.Severity]
		}
		return a.RuleID < b.RuleID
	})
}

var statusLabels = map[string]string{
	rules.StatusFail:         "DÉFAUT",
	rules.StatusPass:         "conforme",
	rules.StatusNotEvaluated: "non évaluée",
	rules.StatusError:        "ERREUR",
}

func printFindings(w io.Writer, snap *model.Snapshot, fs []rules.Finding, warnings []string) {
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Status]++
	}
	fmt.Fprintf(w, "Domaine %s, collecté le %s : %d règles, %d en défaut, %d conformes, %d non évaluées, %d en erreur\n",
		snap.Domain.DNSName, snap.Meta.StartedAt.Format("2006-01-02 15:04"), len(fs),
		counts[rules.StatusFail], counts[rules.StatusPass], counts[rules.StatusNotEvaluated], counts[rules.StatusError])

	for _, f := range fs {
		fmt.Fprintf(w, "\n[%s] %s (%s, %s) : %s\n", statusLabels[f.Status], f.RuleID, f.Rule.Severity,
			strings.ReplaceAll(f.Rule.Category, "_", " "), f.Rule.Title)
		switch f.Status {
		case rules.StatusFail:
			fmt.Fprintf(w, "  %d objet(s) en défaut sur %d examinés\n", len(f.Matches), f.Checked)
			for _, m := range f.Matches {
				fmt.Fprintf(w, "  - %s\n", strings.Join(strings.Fields(m.Message), " "))
			}
			fmt.Fprintf(w, "  Correction : %s\n", strings.Join(strings.Fields(f.Rule.Remediation.Summary), " "))
		case rules.StatusPass:
			fmt.Fprintf(w, "  %d objet(s) examinés\n", f.Checked)
		default:
			fmt.Fprintf(w, "  %s\n", f.Reason)
		}
	}
	for _, msg := range warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}

// printScore affiche le score global, les catégories et les gains rapides.
func printScore(w io.Writer, sc scoring.Result, fs []rules.Finding) {
	note := ""
	if sc.Indicative {
		note = " (indicatif : " + sc.IndicativeReason + ")"
	}
	fmt.Fprintf(w, "Score %.0f/100, niveau de maturité %d/5%s\n", sc.Score, sc.Level, note)
	for _, c := range sc.Categories {
		if !c.Evaluated {
			fmt.Fprintf(w, "  %-22s non évaluée\n", c.Label)
			continue
		}
		fmt.Fprintf(w, "  %-22s %5.1f/100  niveau %d  (%d règle(s), %d en défaut)\n", c.Label, c.Score, c.Level, c.Rules, c.Failing)
	}
	titles := map[string]string{}
	for _, f := range fs {
		titles[f.RuleID] = f.Rule.Title
	}
	if b := sc.Blocking; b != nil {
		fmt.Fprintf(w, "Pour passer au niveau %d : corriger %s (+%.1f points)\n", sc.Level+1, strings.Join(b.RuleIDs, ", "), b.Gain)
	}
	if len(sc.QuickWins) > 0 {
		fmt.Fprintln(w, "Gains rapides (gain / effort) :")
		for i, q := range sc.QuickWins {
			fmt.Fprintf(w, "  %d. %s, %s : +%.1f points, effort %d\n", i+1, q.RuleIDs[0], titles[q.RuleIDs[0]], q.Gain, q.Effort)
		}
	}
	fmt.Fprintln(w)
}

// printTiering affiche les UO de tiering retenues.
func printTiering(w io.Writer, t *enrich.Tiering) {
	if t == nil {
		return
	}
	fmt.Fprintln(w, "Tiering détecté :")
	line := func(label string, o enrich.TierOU) {
		src := ""
		if o.Source == "option" {
			src = " (option)"
		}
		fmt.Fprintf(w, "  %s%s %s : %d UO, %d ordinateur(s), %d compte(s), %d groupe(s)", label, src, o.DN,
			o.OUs, o.Computers, o.Users, o.Groups)
		if len(o.GPOs) > 0 {
			fmt.Fprintf(w, " ; GPO liées : %s", strings.Join(o.GPOs, ", "))
		}
		fmt.Fprintln(w)
	}
	for _, o := range t.Tier1OUs {
		line("Tier 1", o)
	}
	if t.Tier1Reason != "" {
		fmt.Fprintf(w, "  Tier 1 non analysé : %s\n", t.Tier1Reason)
	}
	for _, o := range t.Tier0OUs {
		line("Tier 0", o)
	}
	for _, o := range t.Tier2OUs {
		line("Tier 2", o)
	}
	if len(t.Tier0Hosts) > 0 {
		fmt.Fprintf(w, "  Autorités de certification (Tier 0) : %s\n", strings.Join(t.Tier0Hosts, ", "))
	}
	fmt.Fprintln(w)
}

// csvRows compte les lignes de défaut de l'export CSV (une par objet).
func csvRows(rep *report.Report) int {
	n := 0
	for _, f := range rep.Findings {
		if f.Status == rules.StatusFail {
			n += len(f.Matches)
		}
	}
	return n
}

// sameFile indique si deux chemins de sortie non vides désignent le même fichier.
func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
