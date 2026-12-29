// internal/cli/export.go
//
// Commande « rempart export » : tests Pester et règles Sigma pour les chemins
// ouverts d'un snapshot.
package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/fsutil"
)

func newExportCommand(a *app) *cobra.Command {
	var tier0OUs, tier1OUs, tier2OUs, emergency []string
	var domain, identity, pester, sigma, graph string
	cmd := &cobra.Command{
		Use:   "export <snapshot.json|latest>",
		Short: "Génère graphe interactif, tests Pester et règles Sigma des chemins vers le Tier 0",
		Long: `Pour chaque chemin certain vers le Tier 0 : un test Pester qui échoue tant
que le chemin reste ouvert, et des règles Sigma qui signalent son utilisation.
Rien n'est lu ni écrit dans l'annuaire.

  rempart export snap.json --graph graphe.html --pester chemins.Tests.ps1 --sigma regles-sigma`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if pester == "" && sigma == "" && graph == "" {
				return newUsageError("indiquer au moins une sortie : --graph, --pester ou --sigma")
			}
			opener := &inputOpener{identity: identity, secrets: a.secrets(), notice: cmd.ErrOrStderr()}
			in, err := opener.open(args[0])
			if err != nil {
				return err
			}
			snap, err := in.Select(domain)
			if err != nil {
				return newUsageError("%v", err)
			}
			eopts := enrich.Options{Tier0OUs: tier0OUs, Tier1OUs: tier1OUs, Tier2OUs: tier2OUs, EmergencyAccounts: emergency}
			if in.Forest != nil {
				eopts.Forest = enrich.NewForestContext(in.Forest)
			}
			set := evidence.Build(snap, enrich.BuildWith(snap, snap.Meta.StartedAt, eopts))
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "%s : %d chemin(s) vers le Tier 0\n", set.Domain, set.Paths())
			if pester != "" {
				var b bytes.Buffer
				if err := set.WritePester(&b); err != nil {
					return err
				}
				if err := fsutil.WriteFile(pester, b.Bytes()); err != nil {
					return fmt.Errorf("--pester : %w", err)
				}
				fmt.Fprintf(out, "Tests Pester : %s (%d chemin(s) testé(s))\n", pester, set.Checkable())
			}
			if graph != "" {
				var b bytes.Buffer
				if err := set.WriteGraph(&b); err != nil {
					return err
				}
				if err := fsutil.WriteFile(graph, b.Bytes()); err != nil {
					return fmt.Errorf("--graph : %w", err)
				}
				fmt.Fprintf(out, "Graphe interactif : %s\n", graph)
			}
			if sigma != "" {
				list, err := set.SigmaRules()
				if err != nil {
					return err
				}
				if err := os.MkdirAll(sigma, 0o700); err != nil {
					return fmt.Errorf("--sigma : %w", err)
				}
				for _, r := range list {
					if err := fsutil.WriteFile(filepath.Join(sigma, r.Name), r.Content); err != nil {
						return fmt.Errorf("--sigma : %w", err)
					}
				}
				fmt.Fprintf(out, "Règles Sigma : %d dans %s\n", len(list), sigma)
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&graph, "graph", "", "graphe interactif hors ligne à écrire (fichier HTML)")
	fl.StringVar(&pester, "pester", "", "fichier de tests Pester à écrire (.Tests.ps1)")
	fl.StringVar(&sigma, "sigma", "", "dossier où écrire les règles Sigma")
	fl.StringVar(&domain, "domain", "", "collecte de forêt : domaine à exporter")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable)")
	fl.StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable)")
	fl.StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2 (répétable)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable)")
	return cmd
}
