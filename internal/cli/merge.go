// internal/cli/merge.go
//
// « rempart merge <foret1.json> <foret2.json>… » : rapport d'entreprise hors
// ligne. Chaque fichier est une collecte de forêt (collect --forest) ou de
// domaine, faite avec les identifiants de cette forêt ; les forêts ne sont
// jamais connectées entre elles. Chacune est analysée comme par « analyze »,
// puis les approbations sont reliées à la forêt partenaire collectée.
package cli

import (
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/spf13/cobra"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/enterprise"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
)

func newMergeCommand(a *app) *cobra.Command {
	var rulesDir, output, htmlOut, format, exceptionsPath, signersPath, matrixOut, identity string
	var emergency []string
	var patch patchFlags
	cmd := &cobra.Command{
		Use:   "merge <foret1.json> <foret2.json>...",
		Short: "Rapport d'entreprise : rapproche plusieurs collectes de forêt (approbations, maillon faible) sans les connecter",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" && format != "html" {
				return newUsageError("--format : text, json ou html attendu, reçu %q", format)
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
			table, _, err := patch.load()
			if err != nil {
				return err
			}
			now := time.Now()
			var set *exceptions.Set
			signers, err := exceptionSigners(signersPath, exceptionsPath)
			if err != nil {
				return err
			}
			if exceptionsPath != "" {
				if set, err = enterpriseExceptions(exceptionsPath, signers, loaded, now); err != nil {
					return err
				}
			}
			opener := newOpener(identity, a.secrets(), cmd.ErrOrStderr())
			var inputs []enterprise.ForestInput
			for _, path := range args {
				fi, err := analyzeForestFile(opener, path, engine, emergency, table)
				if err != nil {
					return err
				}
				inputs = append(inputs, fi)
			}
			rep, err := enterprise.BuildWith(inputs, CurrentBuildInfo().Version, now, set)
			if err != nil {
				return newUsageError("%v", err)
			}
			ent, err := rules.LoadEnterprise()
			if err != nil {
				return err
			}
			rep.Provenance = report.NewProvenance(opener.Read, append(append([]*rules.Rule(nil), loaded...), ent...))
			rep.Provenance.EmergencyAccounts = emergency
			if set != nil {
				rep.Provenance.ExceptionsSHA256 = set.SHA256
				rep.Provenance.ExceptionsSignedBy, rep.Provenance.ExceptionsKey = set.SignedBy, set.SignerKey
			}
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
			if matrixOut != "" {
				m := &report.Report{Domain: report.Domain{DNSName: "entreprise"}, Compliance: rep.Compliance}
				if err := m.WriteMatrixCSVFile(matrixOut, report.CSVOptions{Delimiter: ';'}); err != nil {
					return err
				}
			}
			out := cmd.OutOrStdout()
			switch format {
			case "json":
				return rep.WriteJSON(out)
			case "html":
				return rep.WriteHTML(out)
			}
			rep.WriteText(out)
			fmt.Fprintln(out)
			printProvenance(out, rep.Provenance)
			if output != "" {
				fmt.Fprintf(out, "\nRapport JSON : %s\n", output)
			}
			if htmlOut != "" {
				fmt.Fprintf(out, "Rapport HTML : %s\n", htmlOut)
			}
			if matrixOut != "" {
				fmt.Fprintf(out, "Matrice de conformité : %s\n", matrixOut)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&rulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires")
	fl.StringVar(&format, "format", "text", "sortie standard : text, json ou html")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi le rapport d'entreprise JSON dans ce fichier (droits 0600)")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringVar(&exceptionsPath, "exceptions", "", "fichier exceptions.yaml : seules les exceptions RMP-ENT sont appliquées")
	fl.StringVar(&signersPath, "exceptions-signers", "", signersHelp)
	fl.StringVar(&matrixOut, "matrix-csv", "", "écrire aussi la matrice de conformité des constats d'entreprise au format CSV (droits 0600)")
	fl.StringVar(&htmlOut, "html", "", "écrire aussi le rapport d'entreprise HTML dans ce fichier (droits 0600)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable), appliqué à chaque forêt")
	patch.register(cmd)
	return cmd
}

// analyzeForestFile lit une collecte (forêt ou domaine) et l'analyse.
func analyzeForestFile(opener *svc.Opener, path string, engine *rules.Engine, emergency []string, table *enrich.PatchTable) (enterprise.ForestInput, error) {
	in, err := opener.Open(path)
	if err != nil {
		return enterprise.ForestInput{}, fmt.Errorf("%s : %w", path, err)
	}
	b := in.Forest
	if b == nil {
		s := in.Snapshot
		b = &model.ForestBundle{Forest: model.Forest{RootDomain: s.Domain.DNSName,
			Domains: []model.ForestDomain{{DNSName: s.Domain.DNSName, Root: true}}}, Domains: []*model.Snapshot{s}}
	}
	eopts := enrich.Options{EmergencyAccounts: emergency, Forest: enrich.NewForestContext(b), PatchTable: table}
	var reports []*report.Report
	fi := enterprise.ForestInput{Root: b.Forest.RootDomain}
	for _, snap := range b.Domains {
		a := svc.Analyze(snap, engine, eopts, nil, true, CurrentBuildInfo().Version)
		reports = append(reports, a.Report)
		fi.Domains = append(fi.Domains, enterprise.DomainInput{Snap: snap, Er: a.Enriched})
	}
	fr := report.BuildForest(b, reports, CurrentBuildInfo().Version, time.Now())
	fi.Score, fi.Level, fi.Indicative, fi.Weakest = fr.Score.Score, fr.Score.Level, fr.Score.Indicative, fr.Score.WeakestDomain
	return fi, nil
}

// enterpriseExceptions charge le fichier et n'en garde que les exceptions
// RMP-ENT, celles des autres règles relevant de « analyze ».
func enterpriseExceptions(path string, signers []evidence.Signer, loaded []*rules.Rule, now time.Time) (*exceptions.Set, error) {
	ent, err := rules.LoadEnterprise()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, r := range append(append([]*rules.Rule(nil), loaded...), ent...) {
		known[r.ID] = true
	}
	set, err := exceptions.LoadSigned(path, signers, known, now)
	if err != nil {
		return nil, newUsageError("%v", err)
	}
	set = set.Filter(rules.IsEnterprise)
	for _, e := range set.Items {
		if e.Domain != "" {
			return nil, newUsageError("exception %s : « domain » ne s'emploie pas avec %s (le domaine figure dans le nom de l'objet)", e.ID, e.Rule)
		}
	}
	return set, nil
}
