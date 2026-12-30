// internal/cli/drift.go
//
// Commande « rempart drift <référence.json> <actuel.json> » : compare l'état du
// Tier 0 de deux snapshots d'un même domaine, sans accès au domaine.
package cli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/drift"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/model"
)

func newDriftCommand(a *app) *cobra.Command {
	var tier0OUs, tier1OUs, tier2OUs, emergency []string
	var domain, identity, format, output, signersPath string
	var failOnChange bool
	cmd := &cobra.Command{
		Use:   "drift <référence.json> <actuel.json|latest>",
		Short: "Compare l'état du Tier 0 de deux snapshots (identités, droits, GPO, AD CS, approbations)",
		Long: `Compare deux snapshots d'un même domaine et liste ce qui a changé dans le
Tier 0, même quand aucune règle ne bascule : membres des groupes privilégiés,
comptes entrés ou sortis, contrôleurs de domaine, attributs des comptes du
Tier 0, délégations vers un DC ou krbtgt, droits et propriétaires, GPO
appliquées au Tier 0, AD CS et approbations. « ! » signale un changement qui
élargit l'exposition. Une donnée absente d'un des deux snapshots est « non
comparable », jamais « inchangée ». Aucun accès au domaine.

  rempart drift reference.json latest
  rempart drift reference.json actuel.json -o derive.json
  rempart sign reference.json --key rempart-signature
  rempart drift reference.json latest --reference-signers rempart-signature.pub --fail-on-change`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return newUsageError("--format : text ou json attendu, reçu %q", format)
			}
			var signers []evidence.Signer
			if signersPath != "" {
				data, err := readLimited(signersPath, 1<<20)
				if err != nil {
					return newUsageError("signataires de la référence : %v", err)
				}
				if signers, err = evidence.ParseSigners(data); err != nil {
					return newUsageError("signataires de la référence : %v", err)
				}
			}
			opener := &inputOpener{identity: identity, secrets: a.secrets(), notice: cmd.ErrOrStderr()}
			var snaps [2]*model.Snapshot
			var opts [2]enrich.Options
			var signedBy, signedSHA256 string
			for i, path := range args {
				path, err := opener.resolve(path)
				if err != nil {
					return err
				}
				if i == 0 && signers != nil {
					signer, digests, err := verifyFile(path, signers)
					if err != nil {
						return fmt.Errorf("référence %s non vérifiée : %w", path, err)
					}
					signedBy, signedSHA256 = signer.Name, digests.SHA256
					if signedBy == "" {
						signedBy = "la clé de " + filepath.Base(signersPath)
					}
				}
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
			if signers != nil {
				// Le fichier lu doit être celui dont la signature a été vérifiée.
				if opener.read[0].SHA256 != signedSHA256 {
					return errors.New("la référence a changé pendant la lecture")
				}
				rep.Reference.SignedBy = signedBy
			}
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
				if err := rep.WriteJSON(out); err != nil {
					return err
				}
			} else {
				if err := rep.WriteText(out); err != nil {
					return err
				}
				if output != "" {
					fmt.Fprintf(out, "Dérive JSON : %s\n", output)
				}
			}
			// Une comparaison impossible n'est pas une absence de dérive.
			if failOnChange && len(rep.Changes)+len(rep.NotComparable) > 0 {
				return regressionError{msg: fmt.Sprintf("dérive : %d changement(s), %d élément(s) non comparable(s)", len(rep.Changes), len(rep.NotComparable))}
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&format, "format", "text", "sortie standard : text ou json")
	fl.StringVarP(&output, "output", "o", "", "écrire aussi la dérive JSON dans ce fichier (droits 0600)")
	fl.StringVar(&signersPath, "reference-signers", "", "clé publique (.pub) ou liste allowed_signers : exige une signature valide de la référence (<fichier>.sig, « rempart sign »)")
	fl.BoolVar(&failOnChange, "fail-on-change", false, fmt.Sprintf("code de sortie %d en cas de changement ou d'élément non comparable", ExitRegression))
	fl.StringVar(&domain, "domain", "", "collectes de forêt : domaine à comparer")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable)")
	fl.StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable)")
	fl.StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2 (répétable)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable)")
	return cmd
}
