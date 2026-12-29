// internal/cli/entra.go
//
// Commande « rempart entra » : corrélation hors ligne d'un export Entra ID avec
// une collecte AD. « entra script » écrit le script d'export.
package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/entra"
	"github.com/adham-baomar/rempart/internal/fsutil"
)

// maxEntraExport borne la lecture de l'export Entra.
const maxEntraExport = 512 << 20

func newEntraCommand(a *app) *cobra.Command {
	var tier0OUs, emergency []string
	var domain, identity, export, format, output string
	cmd := &cobra.Command{
		Use:   "entra <snapshot.json|latest> --export <entra-export.json>",
		Short: "Rapproche un export Entra ID et une collecte AD, hors ligne",
		Long: `Croise les comptes synchronisés (par leur SID d'origine) pour repérer ce qui
permet de passer de l'AD au locataire Entra ID. Aucune connexion, et le score du
domaine ne change pas.

  rempart entra script -o export-entra.ps1     (puis lancer le script sur un poste connecté)
  rempart entra snap.json --export entra-export.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if export == "" {
				return newUsageError("indiquer --export <entra-export.json> (voir « rempart entra script »)")
			}
			if format != "text" && format != "json" {
				return newUsageError("--format : text ou json attendu, reçu %q", format)
			}
			data, err := readLimited(export, maxEntraExport)
			if err != nil {
				return fmt.Errorf("--export : %w", err)
			}
			tenant, err := entra.Parse(data)
			if err != nil {
				return err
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
			eopts := enrich.Options{Tier0OUs: tier0OUs, EmergencyAccounts: emergency}
			if in.Forest != nil {
				eopts.Forest = enrich.NewForestContext(in.Forest)
			}
			report := entra.Analyze(tenant, snap, enrich.BuildWith(snap, snap.Meta.StartedAt, eopts))

			var b strings.Builder
			if format == "json" {
				enc := json.NewEncoder(&b)
				enc.SetIndent("", "  ")
				if err := enc.Encode(report); err != nil {
					return err
				}
			} else {
				writeEntra(&b, report)
			}
			if output == "" {
				_, err = io.WriteString(cmd.OutOrStdout(), b.String())
				return err
			}
			if err := fsutil.WriteFile(output, []byte(b.String())); err != nil {
				return fmt.Errorf("--output : %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Rapport Entra : %s (%d constat(s))\n", output, len(report.Findings))
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&export, "export", "", "export Entra ID produit par le script (JSON)")
	fl.StringVar(&format, "format", "text", "format : text ou json")
	fl.StringVarP(&output, "output", "o", "", "fichier de sortie (défaut : écran)")
	fl.StringVar(&domain, "domain", "", "collecte de forêt : domaine à rapprocher")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable)")

	var scriptOut string
	script := &cobra.Command{
		Use:   "script",
		Short: "Écrit le script PowerShell d'export Entra ID (lecture seule)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// BOM : Windows PowerShell 5.1 lit sinon le script en ANSI.
			content := append([]byte("\xef\xbb\xbf"), entra.Script...)
			if err := os.WriteFile(scriptOut, content, 0o600); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Script d'export : %s\n", scriptOut)
			return nil
		},
	}
	script.Flags().StringVarP(&scriptOut, "output", "o", "export-entra.ps1", "script à écrire")
	cmd.AddCommand(script)
	return cmd
}

func writeEntra(w io.Writer, r *entra.Report) {
	const day = "02/01/2006 15:04"
	fmt.Fprintf(w, "Domaine %s (collecte du %s) et locataire %s (export du %s)\n",
		r.Domain, r.CollectedAt.Local().Format(day), r.TenantID, r.ExportedAt.Local().Format(day))
	fmt.Fprintf(w, "Comptes Entra : %d, dont %d synchronisé(s), %d retrouvé(s) dans la collecte. Titulaires d'un rôle d'administration : %d.\n\n",
		r.Users, r.Synced, r.Matched, r.RoleHolders)
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "Aucun constat.")
	}
	for _, f := range r.Findings {
		fmt.Fprintf(w, "[%s] %s : %s\n", f.Severity, f.ID, f.Title)
		for _, o := range f.Objects {
			fmt.Fprintf(w, "  - %s\n", o)
		}
		fmt.Fprintf(w, "  Correction : %s\n\n", f.Remediation)
	}
	if n := len(r.Unmatched); n > 0 {
		fmt.Fprintf(w, "%d compte(s) synchronisé(s) absent(s) de cette collecte (autre domaine ou compte supprimé) : %s\n",
			n, strings.Join(r.Unmatched[:min(n, 10)], ", "))
	}
	for _, u := range r.Unchecked {
		fmt.Fprintf(w, "Non vérifié : %s\n", u)
	}
}
