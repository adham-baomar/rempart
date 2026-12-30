// internal/cli/analyze.go
//
// Commande « rempart analyze <snapshot.json> » : enrichit un snapshot, évalue
// les règles (intégrées, plus celles de --rules-dir) et affiche les résultats.
// Aucun accès réseau : l'analyse peut se faire sur un autre poste que la
// collecte. Le score suit docs/PHASE1-ARCHITECTURE.md §5 ; --output écrit le
// rapport JSON complet (schemas/report.schema.json) et --html le rapport HTML
// autonome, --sarif l'export SARIF 2.1.0 et --csv l'export CSV des défauts
// (un objet par ligne). --format choisit ce qui est écrit sur la sortie
// standard. Sur une collecte de forêt (collect --forest), chaque domaine est
// analysé et le rapport de forêt donne le score de la forêt (analyze_forest.go) ;
// --domain n'en analyse qu'un.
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

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/scoring"
	"github.com/adham-baomar/rempart/internal/simulate"
)

var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

func newAnalyzeCommand(a *app) *cobra.Command {
	var rulesDir, format, output, htmlOut, sarifOut, csvOut, csvDelim, matrixOut, exceptionsPath, signersPath, baselinePath string
	var historyPaths []string
	var tier0OUs, tier1OUs, tier2OUs, emergency []string
	var csvNoBOM bool
	var domain, identity string
	var patch patchFlags
	cmd := &cobra.Command{
		Use:   "analyze <snapshot.json|latest>",
		Short: "Évalue les règles sur un snapshot (sans connexion au domaine)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" && format != "html" && format != "sarif" && format != "csv" {
				return newUsageError("--format : text, json, html, sarif ou csv attendu, reçu %q", format)
			}
			outs := []string{output, htmlOut, sarifOut, csvOut, matrixOut}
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
			base, err := loadBaseline(baselinePath)
			if err != nil {
				return err
			}
			history, err := loadHistory(historyPaths, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			opener := &inputOpener{identity: identity, secrets: a.secrets(), notice: cmd.ErrOrStderr()}
			in, err := opener.open(args[0])
			if err != nil {
				return err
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
			prov := report.NewProvenance(opener.read, loaded)
			prov.EmergencyAccounts, prov.Tier0OUs, prov.Tier1OUs, prov.Tier2OUs = emergency, tier0OUs, tier1OUs, tier2OUs
			var exc *excContext
			signers, err := exceptionSigners(signersPath, exceptionsPath)
			if err != nil {
				return err
			}
			if exceptionsPath != "" {
				known := map[string]bool{}
				for _, r := range loaded {
					known[r.ID] = true
				}
				ent, err := rules.LoadEnterprise()
				if err != nil {
					return err
				}
				for _, r := range ent {
					known[r.ID] = true
				}
				now := time.Now()
				set, err := exceptions.LoadSigned(exceptionsPath, signers, known, now)
				if err != nil {
					return newUsageError("%v", err)
				}
				// Les exceptions RMP-ENT sont celles de « rempart merge ».
				prov.ExceptionsSHA256 = set.SHA256
				prov.ExceptionsSignedBy, prov.ExceptionsKey = set.SignedBy, set.SignerKey
				set = set.Filter(func(rule string) bool { return !rules.IsEnterprise(rule) })
				exc = &excContext{set: set, source: exceptionsPath, now: now}
			}
			eopts := enrich.Options{Tier0OUs: tier0OUs, Tier1OUs: tier1OUs, Tier2OUs: tier2OUs, EmergencyAccounts: emergency}
			if eopts.PatchTable, prov.PatchTable, err = patch.load(); err != nil {
				return err
			}
			if in.Forest != nil {
				// Résolution des comptes des autres domaines (règles inter-domaines).
				eopts.Forest = enrich.NewForestContext(in.Forest)
			}
			out := cmd.OutOrStdout()
			files := analyzeOutputs{json: output, html: htmlOut, sarif: sarifOut, csv: csvOut, matrix: matrixOut, csvOpt: csvOpt}

			if in.Forest != nil && domain == "" {
				if len(tier0OUs)+len(tier1OUs)+len(tier2OUs) > 0 {
					return newUsageError("--tier0-ou, --tier1-ou et --tier2-ou portent sur un seul domaine : ajouter --domain")
				}
				if len(historyPaths) > 0 {
					return newUsageError("--history porte sur un seul domaine : ajouter --domain")
				}
				return analyzeForest(out, cmd.ErrOrStderr(), in.Forest, engine, eopts, files, format, exc, base, prov)
			}

			snap, err := in.Select(domain)
			if err != nil {
				return newUsageError("%v", err)
			}
			a := analyzeOne(snap, engine, eopts, exc, false)
			a.rep.Provenance = prov
			var trend *report.Diff
			if base != nil {
				if trend, err = attachDomainBaseline(a.rep, base, cmd.ErrOrStderr()); err != nil {
					return err
				}
			}
			// La baseline est aussi un point de la courbe.
			if base != nil {
				history = append(history, historyFile{path: baselinePath, report: *base, named: true})
			}
			if err := attachHistory(a.rep, history, cmd.ErrOrStderr()); err != nil {
				return err
			}
			if htmlOut != "" || format == "html" {
				// En dernier : le calcul des coupures modifie le snapshot en mémoire.
				a.rep.Executive = executiveOf(a, engine, eopts)
			}
			if err := files.write(a.rep, nil); err != nil {
				return err
			}
			switch format {
			case "json":
				return a.rep.WriteJSON(out)
			case "html":
				return a.rep.WriteHTML(out)
			case "sarif":
				return a.rep.WriteSARIF(out)
			case "csv":
				return a.rep.WriteCSV(out, csvOpt)
			}
			printScore(out, a.rep.Score, a.rep.ScoreWithExceptions, a.findings)
			if trend != nil {
				printTrend(out, trend)
				fmt.Fprintln(out)
			}
			if len(historyPaths) > 0 {
				if n := len(a.rep.History); n == 0 {
					fmt.Fprintln(out, "Évolution : aucun audit précédent, pas encore de courbe")
				} else {
					fmt.Fprintf(out, "Évolution : %d audits dans la courbe du rapport HTML\n\n", n+1)
				}
			}
			printProvenance(out, prov)
			printTiering(out, a.er.Tiering)
			printFindings(out, snap, a.findings, a.er.Warnings, a.acc)
			files.print(out, csvRows(a.rep), report.MatrixRows(a.rep, nil))
			return nil
		},
	}
	patch.register(cmd)
	fl := cmd.Flags()
	fl.StringVar(&domain, "domain", "", "collecte de forêt (--forest) : n'analyser que ce domaine (sans : toute la forêt, score de forêt)")
	fl.StringVar(&rulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires (une règle de même identifiant remplace la règle intégrée)")
	fl.StringVar(&format, "format", "text", "sortie standard : text (lisible), json, html, sarif (rapport complet) ou csv (défauts)")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi le rapport JSON complet dans ce fichier (droits 0600)")
	fl.StringVar(&htmlOut, "html", "", "écrire aussi le rapport HTML autonome dans ce fichier (droits 0600)")
	fl.StringVar(&sarifOut, "sarif", "", "écrire aussi l'export SARIF 2.1.0 dans ce fichier (droits 0600)")
	fl.StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable) ; remplace la détection automatique des UO nommées T1, Tier 1…")
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable) ; remplace la détection automatique des UO nommées T0, Tier 0…")
	fl.StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2, postes de travail (répétable) ; remplace la détection automatique des UO nommées T2, Tier 2…")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (« compte » ou « DOMAINE\\compte », répétable) : exclu des règles Protected Users et silos, contrôlé par RMP-PRIV-015 ; le RID 500 l'est toujours")
	fl.StringVar(&csvOut, "csv", "", "écrire aussi l'export CSV des défauts, un objet par ligne, dans ce fichier (droits 0600)")
	fl.StringVar(&matrixOut, "matrix-csv", "", "écrire aussi la matrice de conformité (exigence, règle, preuve, statut) au format CSV dans ce fichier (droits 0600)")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringVar(&exceptionsPath, "exceptions", "", "fichier exceptions.yaml : défauts connus et acceptés (règle + objets nommés, justification, approbateur, date, échéance 12 mois au plus) ; ils sortent du score « avec exceptions » mais restent listés")
	fl.StringVar(&signersPath, "exceptions-signers", "", signersHelp)
	fl.StringVar(&baselinePath, "baseline", "", "rapport JSON d'un audit précédent (analyze -o) : le rapport HTML affiche la tendance (flèche par règle et par exigence, score avant/après, défauts apparus et corrigés) ; sans cette option, rien ne change")
	fl.StringArrayVar(&historyPaths, "history", nil, "rapports JSON d'audits précédents (analyze -o), fichier ou répertoire, répétable : le rapport HTML trace la courbe d'évolution du score")
	fl.StringVar(&csvDelim, "csv-delimiter", ";", "séparateur CSV : ; (Excel en français), , ou tab")
	fl.BoolVar(&csvNoBOM, "csv-no-bom", false, "ne pas écrire le BOM UTF-8 en tête du CSV (Excel en a besoin pour les accents)")
	return cmd
}

// analysis est le résultat de l'analyse d'un domaine.
type analysis struct {
	snap     *model.Snapshot
	er       *enrich.Result
	findings []rules.Finding
	rep      *report.Report
	acc      *exceptions.Applied
}

// excContext est le fichier d'exceptions chargé pour l'analyse.
type excContext struct {
	set    *exceptions.Set
	source string
	now    time.Time
}

// analyzeOne enrichit un snapshot, évalue les règles et construit le rapport.
// exc peut être nil (aucune exception) ; forest : analyse d'une forêt entière.
func analyzeOne(snap *model.Snapshot, engine *rules.Engine, eopts enrich.Options, exc *excContext, forest bool) analysis {
	er := enrich.BuildWith(snap, snap.Meta.StartedAt, eopts)
	findings := engine.Run(snap, er)
	sortFindings(findings)
	var acc *exceptions.Applied
	source := ""
	if exc != nil {
		acc = exc.set.Apply(snap.Domain.DNSName, findings, exc.now, forest)
		source = exc.source
	}
	rep := report.BuildWith(snap, findings, CurrentBuildInfo().Version, time.Now(), acc, source)
	rep.Tiering = report.TieringOf(er.Tiering)
	rep.AttackPaths = report.AttackPathsOf(er)
	// La matrice ne dépend que des constats ; une erreur ne peut venir que des
	// fichiers d'exigences embarqués, couverts par les tests.
	if m, err := compliance.EvaluateWith(findings, acc); err == nil {
		rep.Compliance = m
	}
	return analysis{snap: snap, er: er, findings: findings, rep: rep, acc: acc}
}

// executiveCuts borne les coupures de la synthèse COMEX.
const executiveCuts = 4

// executiveOf calcule l'exposition du Tier 0 et les coupures à proposer dans
// la synthèse. a.snap est modifié quand il existe des chemins.
func executiveOf(a analysis, engine *rules.Engine, eopts enrich.Options) *report.Executive {
	x := &report.Executive{Exposed: len(a.er.Tier0Exposure())}
	if a.rep.AttackPaths == nil {
		return x
	}
	first := true
	plan := simulate.Suggest(a.snap, executiveCuts, func(snap *model.Snapshot) (*enrich.Result, *report.Report) {
		if first {
			first = false
			return a.er, a.rep
		}
		r := analyzeOne(snap, engine, eopts, nil, false)
		return r.er, r.rep
	})
	for _, s := range plan.Steps {
		x.Cuts = append(x.Cuts, report.ExecutiveCut{Action: s.Action, Exposed: s.Exposed, Score: s.Score})
	}
	x.PathsLeft = len(plan.Remaining)
	return x
}

// analyzeOutputs regroupe les fichiers demandés par -o, --html, --sarif, --csv.
type analyzeOutputs struct {
	json, html, sarif, csv, matrix string
	csvOpt                         report.CSVOptions
}

// write écrit les fichiers demandés, pour un domaine (rep) ou une forêt (fr).
func (o analyzeOutputs) write(rep *report.Report, fr *report.ForestReport) error {
	steps := []struct {
		path string
		dom  func(string) error
		fst  func(string) error
	}{
		{o.json, func(p string) error { return rep.WriteFile(p) }, func(p string) error { return fr.WriteFile(p) }},
		{o.html, func(p string) error { return rep.WriteHTMLFile(p) }, func(p string) error { return fr.WriteHTMLFile(p) }},
		{o.sarif, func(p string) error { return rep.WriteSARIFFile(p) }, func(p string) error { return fr.WriteSARIFFile(p) }},
		{o.csv, func(p string) error { return rep.WriteCSVFile(p, o.csvOpt) }, func(p string) error { return fr.WriteCSVFile(p, o.csvOpt) }},
		{o.matrix, func(p string) error { return rep.WriteMatrixCSVFile(p, o.csvOpt) }, func(p string) error { return fr.WriteMatrixCSVFile(p, o.csvOpt) }},
	}
	for _, s := range steps {
		if s.path == "" {
			continue
		}
		write := s.dom
		if fr != nil {
			write = s.fst
		}
		if err := write(s.path); err != nil {
			return err
		}
	}
	return nil
}

// print rappelle les fichiers écrits (sortie texte).
func (o analyzeOutputs) print(w io.Writer, csvLines, matrixLines int) {
	if o.json != "" {
		fmt.Fprintf(w, "\nRapport JSON : %s\n", o.json)
	}
	if o.html != "" {
		fmt.Fprintf(w, "Rapport HTML : %s\n", o.html)
	}
	if o.sarif != "" {
		fmt.Fprintf(w, "Export SARIF : %s\n", o.sarif)
	}
	if o.csv != "" {
		fmt.Fprintf(w, "Export CSV : %s (%d ligne(s) de défaut)\n", o.csv, csvLines)
	}
	if o.matrix != "" {
		fmt.Fprintf(w, "Matrice de conformité : %s (%d ligne(s))\n", o.matrix, matrixLines)
	}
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

func printFindings(w io.Writer, snap *model.Snapshot, fs []rules.Finding, warnings []string, acc *exceptions.Applied) {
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
			printMatches(w, f, acc)
			if f.Reason != "" {
				fmt.Fprintf(w, "  %s\n", f.Reason)
			}
			fmt.Fprintf(w, "  Correction : %s\n", strings.Join(strings.Fields(f.Rule.Remediation.Summary), " "))
		case rules.StatusPass:
			fmt.Fprintf(w, "  %d objet(s) examinés\n", f.Checked)
		default:
			fmt.Fprintf(w, "  %s\n", f.Reason)
		}
	}
	printExceptions(w, acc)
	for _, msg := range warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}

// printMatches liste les objets en défaut ; un défaut accepté reste listé.
func printMatches(w io.Writer, f rules.Finding, acc *exceptions.Applied) {
	for _, m := range f.Matches {
		mark := ""
		if ref, ok := acc.Lookup(f.RuleID, m.Object); ok {
			mark = fmt.Sprintf(" [ACCEPTÉ %s, approuvé par %s, jusqu'au %s]", ref.ID, ref.ApprovedBy, ref.Expires)
		}
		fmt.Fprintf(w, "  - %s%s\n", strings.Join(strings.Fields(m.Message), " "), mark)
	}
}

// printExceptions résume les exceptions et leurs avertissements.
func printExceptions(w io.Writer, acc *exceptions.Applied) {
	if acc == nil {
		return
	}
	active, expired, stale := acc.Counts()
	fmt.Fprintf(w, "\nExceptions : %d objet(s) accepté(s) par %d exception(s) active(s), %d expirée(s), %d périmée(s)\n", acc.Count(), active, expired, stale)
	for _, msg := range acc.Warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}

// printScore affiche le score global, les catégories et les gains rapides.
func printScore(w io.Writer, sc scoring.Result, withExc *scoring.Result, fs []rules.Finding) {
	note := ""
	if sc.Indicative {
		note = " (indicatif : " + sc.IndicativeReason + ")"
	}
	fmt.Fprintf(w, "Score %.0f/100, niveau de maturité %d/5%s\n", sc.Score, sc.Level, note)
	if withExc != nil {
		fmt.Fprintf(w, "Score avec exceptions %.1f/100 (%+.1f point(s)), niveau de maturité %d/5 (le score ci-dessus est le score mesuré, sans exceptions)\n", withExc.Score, withExc.Score-sc.Score, withExc.Level)
	}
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

// printProvenance affiche les empreintes et signale un catalogue modifié.
func printProvenance(w io.Writer, p *report.Provenance) {
	for _, in := range p.Inputs {
		fmt.Fprintf(w, "Fichier analysé : %s (SHA-256 %s)\n", in.Name, in.SHA256)
	}
	fmt.Fprintf(w, "Catalogue : %d règles (SHA-256 %s)\n", p.Catalogue.Rules, p.Catalogue.SHA256)
	if s := p.ExceptionsSignature(); s != "" {
		fmt.Fprintf(w, "Signature : %s\n", s)
	}
	if t := p.PatchTable; t != nil {
		fmt.Fprintf(w, "Table des correctifs : %s, signée par %s (SHA-256 %s)\n", t.Date, t.SignedBy, t.SHA256)
	}
	for _, msg := range p.Warnings() {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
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
