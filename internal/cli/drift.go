// internal/cli/drift.go
//
// Commande « rempart drift <référence.json> <actuel.json> » : compare l'état du
// Tier 0 de deux snapshots d'un même domaine, sans accès au domaine.
package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/drift"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

func newDriftCommand(a *app) *cobra.Command {
	var tier0OUs, tier1OUs, tier2OUs, emergency []string
	var domain, identity, format, output string
	cmd := &cobra.Command{
		Use:   "drift <référence.json> <actuel.json|latest>",
		Short: "Compare l'état du Tier 0 de deux snapshots (membres, comptes, DC, délégations)",
		Long: `Compare deux snapshots d'un même domaine et liste ce qui a changé dans le
Tier 0, même quand aucune règle ne bascule : membres des groupes privilégiés,
comptes entrés ou sortis, contrôleurs de domaine, attributs des comptes du
Tier 0 et délégations vers un DC ou krbtgt. « ! » signale un changement qui
élargit l'exposition. Une donnée absente d'un des deux snapshots est « non
comparable », jamais « inchangée ». Aucun accès au domaine.

  rempart drift reference.json latest
  rempart drift reference.json actuel.json -o derive.json`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return newUsageError("--format : text ou json attendu, reçu %q", format)
			}
			opener := &inputOpener{identity: identity, secrets: a.secrets(), notice: cmd.ErrOrStderr()}
			var snaps [2]*model.Snapshot
			var opts [2]enrich.Options
			for i, path := range args {
				in, err := opener.open(path)
				if err != nil {
					return err
				}
				if snaps[i], err = in.Select(domain); err != nil {
					return newUsageError("%s : %v", path, err)
				}
				opts[i] = enrich.Options{Tier0OUs: tier0OUs, Tier1OUs: tier1OUs, Tier2OUs: tier2OUs, EmergencyAccounts: emergency}
				if in.Forest != nil {
					opts[i].Forest = enrich.NewForestContext(in.Forest)
				}
			}
			rep, err := drift.Compare(snaps[0], snaps[1], drift.Options{Reference: opts[0], Current: opts[1]})
			if errors.Is(err, drift.ErrDomainMismatch) {
				return newUsageError("%v", err)
			}
			if err != nil {
				return err
			}
			rep.Reference.File, rep.Reference.SHA256 = opener.read[0].Name, opener.read[0].SHA256
			rep.Current.File, rep.Current.SHA256 = opener.read[1].Name, opener.read[1].SHA256
			if opener.read[0].SHA256 == opener.read[1].SHA256 {
				rep.Warnings = append(rep.Warnings, "les deux fichiers sont identiques : le snapshot est comparé à lui-même")
			}
			for _, w := range rep.Warnings {
				fmt.Fprintln(cmd.ErrOrStderr(), "rempart : attention,", w)
			}
			if output != "" {
				if err := rep.WriteFile(output); err != nil {
					return err
				}
			}
			out := cmd.OutOrStdout()
			if format == "json" {
				return rep.WriteJSON(out)
			}
			if err := rep.WriteText(out); err != nil {
				return err
			}
			if output != "" {
				fmt.Fprintf(out, "Dérive JSON : %s\n", output)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&format, "format", "text", "sortie standard : text ou json")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi la dérive JSON dans ce fichier (droits 0600)")
	fl.StringVar(&domain, "domain", "", "collectes de forêt : domaine à comparer")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable)")
	fl.StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable)")
	fl.StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2 (répétable)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable)")
	return cmd
}
