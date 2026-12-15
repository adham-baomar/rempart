// internal/cli/diff.go
//
// Commande « rempart diff <ancien.json> <nouveau.json> » : compare deux
// rapports JSON (produits par « rempart analyze -o ») d'un même domaine.
// --fail-on-regression renvoie le code ExitRegression si un défaut est apparu
// ou si le niveau de maturité a baissé, pour une tâche planifiée ou une CI.
package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/adham75/rempart/internal/report"
)

// regressionError signale une régression détectée par diff --fail-on-regression.
type regressionError struct{ msg string }

func (e regressionError) Error() string { return e.msg }

func newDiffCommand(_ *app) *cobra.Command {
	var format, output string
	var force, failOnRegression bool
	cmd := &cobra.Command{
		Use:   "diff <ancien.json> <nouveau.json>",
		Short: "Compare deux rapports JSON du même domaine (défauts apparus, corrigés, score)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return newUsageError("--format : text ou json attendu, reçu %q", format)
			}
			oldR, err := readReportFile(args[0])
			if err != nil {
				return err
			}
			newR, err := readReportFile(args[1])
			if err != nil {
				return err
			}
			if newR.Collection.StartedAt.Before(oldR.Collection.StartedAt) {
				fmt.Fprintln(cmd.ErrOrStderr(), "rempart : attention, le second rapport est plus ancien que le premier (ordre attendu : <ancien> <nouveau>)")
			}
			d, err := report.Compare(oldR, newR, force)
			if errors.Is(err, report.ErrDomainMismatch) {
				return newUsageError("%v", err)
			}
			if err != nil {
				return err
			}
			if output != "" {
				if err := d.WriteFile(output); err != nil {
					return err
				}
			}
			out := cmd.OutOrStdout()
			if format == "json" {
				err = d.WriteJSON(out)
			} else {
				err = d.WriteText(out)
				if err == nil && output != "" {
					fmt.Fprintf(out, "\nComparaison JSON : %s\n", output)
				}
			}
			if err != nil {
				return err
			}
			if failOnRegression && d.Regression() {
				return regressionError{msg: fmt.Sprintf("régression : %d défaut(s) apparu(s), %d objet(s) nouvellement en défaut, niveau %d -> %d",
					d.Counts[report.ChangeNewFailure], d.NewObjects, d.Old.Level, d.New.Level)}
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&format, "format", "text", "sortie standard : text ou json")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi la comparaison JSON dans ce fichier (droits 0600)")
	fl.BoolVar(&force, "force", false, "comparer même si les rapports portent sur des domaines différents")
	fl.BoolVar(&failOnRegression, "fail-on-regression", false, fmt.Sprintf("code de sortie %d si un défaut apparaît ou si le niveau baisse", ExitRegression))
	return cmd
}

func readReportFile(path string) (*report.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, newUsageError("rapport illisible : %v", err)
	}
	defer f.Close()
	r, err := report.ReadReport(f)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", path, err)
	}
	return r, nil
}
