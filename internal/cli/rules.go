// internal/cli/rules.go
//
// Commande « rempart rules » : liste les règles chargées (intégrées et, avec
// --rules-dir, externes), en texte, en Markdown (docs/RULES.md) ou en JSON.
// Elle valide aussi les règles externes : une règle invalide fait échouer la
// commande avec la liste des problèmes, ce qui sert de vérification en CI.
package cli

import (
	"encoding/json"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
)

func newRulesCommand(_ *app) *cobra.Command {
	var rulesDir, format string
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Liste et documente les règles (texte, markdown ou json)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			for _, r := range loaded {
				if _, err := rules.Compile(r); err != nil {
					return err
				}
			}
			w := cmd.OutOrStdout()
			ent, err := rules.LoadEnterprise()
			if err != nil {
				return err
			}
			switch format {
			case "text":
				if err := report.WriteRulesText(w, loaded); err != nil {
					return err
				}
				return report.WriteEnterpriseText(w, ent)
			case "markdown":
				if err := report.WriteRulesMarkdown(w, loaded); err != nil {
					return err
				}
				return report.WriteEnterpriseMarkdown(w, ent)
			case "json":
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(loaded)
			default:
				return newUsageError("--format : %q inconnu (text, markdown, json)", format)
			}
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&rulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires à valider et lister")
	fl.StringVar(&format, "format", "text", "format de sortie : text, markdown ou json")
	return cmd
}
