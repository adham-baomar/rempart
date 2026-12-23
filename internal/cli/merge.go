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

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/enterprise"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
)

func newMergeCommand(_ *app) *cobra.Command {
	var rulesDir, output, htmlOut, format string
	var emergency []string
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
			var inputs []enterprise.ForestInput
			for _, path := range args {
				fi, err := analyzeForestFile(path, engine, emergency)
				if err != nil {
					return err
				}
				inputs = append(inputs, fi)
			}
			rep, err := enterprise.Build(inputs, CurrentBuildInfo().Version, time.Now())
			if err != nil {
				return newUsageError("%v", err)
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
			out := cmd.OutOrStdout()
			switch format {
			case "json":
				return rep.WriteJSON(out)
			case "html":
				return rep.WriteHTML(out)
			}
			rep.WriteText(out)
			if output != "" {
				fmt.Fprintf(out, "\nRapport JSON : %s\n", output)
			}
			if htmlOut != "" {
				fmt.Fprintf(out, "Rapport HTML : %s\n", htmlOut)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&rulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires")
	fl.StringVar(&format, "format", "text", "sortie standard : text, json ou html")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi le rapport d'entreprise JSON dans ce fichier (droits 0600)")
	fl.StringVar(&htmlOut, "html", "", "écrire aussi le rapport d'entreprise HTML dans ce fichier (droits 0600)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable), appliqué à chaque forêt")
	return cmd
}

// analyzeForestFile lit une collecte (forêt ou domaine) et l'analyse.
func analyzeForestFile(path string, engine *rules.Engine, emergency []string) (enterprise.ForestInput, error) {
	f, err := os.Open(path)
	if err != nil {
		return enterprise.ForestInput{}, newUsageError("fichier illisible : %v", err)
	}
	defer f.Close()
	in, err := model.ReadInput(f)
	if err != nil {
		return enterprise.ForestInput{}, fmt.Errorf("%s : %w", path, err)
	}
	b := in.Forest
	if b == nil {
		s := in.Snapshot
		b = &model.ForestBundle{Forest: model.Forest{RootDomain: s.Domain.DNSName,
			Domains: []model.ForestDomain{{DNSName: s.Domain.DNSName, Root: true}}}, Domains: []*model.Snapshot{s}}
	}
	eopts := enrich.Options{EmergencyAccounts: emergency, Forest: enrich.NewForestContext(b)}
	var reports []*report.Report
	fi := enterprise.ForestInput{Root: b.Forest.RootDomain}
	for _, snap := range b.Domains {
		a := analyzeOne(snap, engine, eopts, nil, true)
		reports = append(reports, a.rep)
		fi.Domains = append(fi.Domains, enterprise.DomainInput{Snap: snap, Er: a.er})
	}
	fr := report.BuildForest(b, reports, CurrentBuildInfo().Version, time.Now())
	fi.Score, fi.Level, fi.Indicative, fi.Weakest = fr.Score.Score, fr.Score.Level, fr.Score.Indicative, fr.Score.WeakestDomain
	return fi, nil
}
