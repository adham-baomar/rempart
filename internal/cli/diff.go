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
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/report"
)

// regressionError signale une régression détectée par diff --fail-on-regression.
type regressionError struct{ msg string }

func (e regressionError) Error() string { return e.msg }

func newDiffCommand(_ *app) *cobra.Command {
	var format, output string
	var force, failOnRegression bool
	cmd := &cobra.Command{
		Use:   "diff <ancien.json> <nouveau.json>",
		Short: "Compare deux rapports JSON du même domaine ou de la même forêt (défauts apparus, corrigés, score)",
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
			if (oldR.Forest == nil) != (newR.Forest == nil) {
				return newUsageError("un rapport de forêt ne se compare qu'à un rapport de forêt (analyser le même domaine avec --domain pour comparer à un rapport de domaine)")
			}
			for _, msg := range report.CompareProvenance(oldR.Provenance(), newR.Provenance()) {
				fmt.Fprintln(cmd.ErrOrStderr(), "rempart : attention,", msg)
			}
			var d diffResult
			if oldR.Forest != nil {
				if newR.Forest.Forest.CollectedAt.Before(oldR.Forest.Forest.CollectedAt) {
					fmt.Fprintln(cmd.ErrOrStderr(), "rempart : attention, le second rapport est plus ancien que le premier (ordre attendu : <ancien> <nouveau>)")
				}
				fd, err := report.CompareForest(oldR.Forest, newR.Forest, force)
				if errors.Is(err, report.ErrDomainMismatch) {
					return newUsageError("%v", err)
				}
				if err != nil {
					return err
				}
				d = forestDiff{fd}
			} else {
				if newR.Domain.Collection.StartedAt.Before(oldR.Domain.Collection.StartedAt) {
					fmt.Fprintln(cmd.ErrOrStderr(), "rempart : attention, le second rapport est plus ancien que le premier (ordre attendu : <ancien> <nouveau>)")
				}
				dd, err := report.Compare(oldR.Domain, newR.Domain, force)
				if errors.Is(err, report.ErrDomainMismatch) {
					return newUsageError("%v", err)
				}
				if err != nil {
					return err
				}
				d = domainDiff{dd}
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
				return regressionError{msg: d.regressionMessage()}
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&format, "format", "text", "sortie standard : text ou json")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi la comparaison JSON dans ce fichier (droits 0600)")
	fl.BoolVar(&force, "force", false, "comparer même si les rapports portent sur des domaines (ou des forêts) différents")
	fl.BoolVar(&failOnRegression, "fail-on-regression", false, fmt.Sprintf("code de sortie %d si un défaut apparaît ou si le niveau baisse", ExitRegression))
	return cmd
}

func readReportFile(path string) (report.AnyReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return report.AnyReport{}, newUsageError("rapport illisible : %v", err)
	}
	defer f.Close()
	r, err := report.ReadAnyReport(f)
	if err != nil {
		return report.AnyReport{}, fmt.Errorf("%s : %w", path, err)
	}
	return r, nil
}

// diffResult : comparaison de deux rapports de domaine ou de forêt.
type diffResult interface {
	WriteFile(path string) error
	WriteJSON(w io.Writer) error
	WriteText(w io.Writer) error
	Regression() bool
	regressionMessage() string
}

type domainDiff struct{ *report.Diff }

func (d domainDiff) regressionMessage() string {
	return fmt.Sprintf("régression : %d défaut(s) apparu(s), %d objet(s) nouvellement en défaut, niveau %d -> %d",
		d.Counts[report.ChangeNewFailure], d.NewObjects, d.Old.Level, d.New.Level)
}

type forestDiff struct{ *report.ForestDiff }

func (d forestDiff) regressionMessage() string {
	nf, no := d.Totals()
	msg := fmt.Sprintf("régression : %d défaut(s) apparu(s), %d objet(s) nouvellement en défaut, niveau de la forêt %d -> %d",
		nf, no, d.Old.Level, d.New.Level)
	if len(d.RemovedDomains) > 0 {
		msg += ", domaine(s) plus analysé(s) : " + strings.Join(d.RemovedDomains, ", ")
	}
	return msg
}
