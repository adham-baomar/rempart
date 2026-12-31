// internal/cli/simulate.go
//
// Commande « rempart simulate <snapshot.json> » : retire virtuellement un
// membre de groupe, les droits d'un principal sur un objet ou un lien de GPO,
// rejoue l'analyse complète et compare (chemins vers le Tier 0, comptes
// exposés, règles, score). Aucun accès réseau, aucune écriture.
package cli

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/spf13/cobra"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/simulate"
)

func newSimulateCommand(a *app) *cobra.Command {
	var members, aces, gpos []string
	var tier0OUs, tier1OUs, tier2OUs, emergency []string
	var domain, identity, rulesDir, format string
	var suggest int
	var patch patchFlags
	cmd := &cobra.Command{
		Use:   "simulate <snapshot.json|latest>",
		Short: "Simule des retraits (membre, droit, lien de GPO) et mesure leur effet",
		Long: `Applique des retraits à une copie en mémoire du snapshot, puis rejoue
l'analyse : chemins vers le Tier 0 fermés, comptes encore exposés, règles
corrigées et score. Rien n'est écrit dans l'annuaire ni dans le snapshot.

  rempart simulate snap.json --remove-member "jdupont>Domain Admins"
  rempart simulate snap.json --remove-ace "helpdesk>svc_sql"
  rempart simulate snap.json --unlink-gpo "Outils>OU=Serveurs,DC=corp,DC=test"
  rempart simulate snap.json --suggest 5`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return newUsageError("--format : text ou json attendu, reçu %q", format)
			}
			var changes []simulate.Change
			for _, f := range []struct {
				flag, kind string
				values     []string
			}{
				{"--remove-member", simulate.KindRemoveMember, members},
				{"--remove-ace", simulate.KindRemoveACE, aces},
				{"--unlink-gpo", simulate.KindUnlinkGPO, gpos},
			} {
				for _, v := range f.values {
					c, err := simulate.Parse(f.kind, v)
					if err != nil {
						return newUsageError("%s %v", f.flag, err)
					}
					changes = append(changes, c)
				}
			}
			if suggest < 0 || suggest > simulate.MaxSuggestions {
				return newUsageError("--suggest : de 1 à %d, reçu %d", simulate.MaxSuggestions, suggest)
			}
			if len(changes) == 0 && suggest == 0 {
				return newUsageError("indiquer au moins un --remove-member, --remove-ace, --unlink-gpo ou --suggest N")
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
			opener := newOpener(identity, a.secrets(), cmd.ErrOrStderr())
			in, err := opener.Open(args[0])
			if err != nil {
				return err
			}
			snap, err := in.Select(domain)
			if err != nil {
				return newUsageError("%v", err)
			}
			table, _, err := patch.load()
			if err != nil {
				return err
			}
			analyze := func(snap *model.Snapshot) svc.Analysis {
				eopts := enrich.Options{Tier0OUs: tier0OUs, Tier1OUs: tier1OUs, Tier2OUs: tier2OUs, EmergencyAccounts: emergency, PatchTable: table}
				if in.Forest != nil {
					eopts.Forest = enrich.NewForestContext(in.Forest)
				}
				return svc.Analyze(snap, engine, eopts, nil, false, CurrentBuildInfo().Version)
			}
			state := func(snap *model.Snapshot) simulate.State {
				r := analyze(snap)
				return simulate.Capture(r.Enriched, r.Report)
			}
			if suggest > 0 {
				// Les retraits demandés, s'il y en a, sont faits avant le plan.
				applied, err := simulate.Apply(snap, changes)
				if err != nil {
					return newUsageError("%v", err)
				}
				plan := simulate.Suggest(snap, suggest, func(snap *model.Snapshot) (*enrich.Result, *report.Report) {
					r := analyze(snap)
					return r.Enriched, r.Report
				})
				plan.Changes = applied
				if format == "json" {
					return plan.WriteJSON(cmd.OutOrStdout())
				}
				return plan.WriteText(cmd.OutOrStdout())
			}
			// L'état initial est figé avant que le snapshot ne soit modifié.
			before := state(snap)
			applied, err := simulate.Apply(snap, changes)
			if err != nil {
				return newUsageError("%v", err)
			}
			outcome, err := simulate.Compare(before, state(snap), applied)
			if err != nil {
				return fmt.Errorf("comparaison : %w", err)
			}
			if format == "json" {
				return outcome.WriteJSON(cmd.OutOrStdout())
			}
			return outcome.WriteText(cmd.OutOrStdout())
		},
	}
	patch.register(cmd)
	fl := cmd.Flags()
	fl.StringArrayVar(&members, "remove-member", nil, "« membre>groupe » : retirer un membre direct (répétable)")
	fl.StringArrayVar(&aces, "remove-ace", nil, "« qui>objet » : retirer les droits d'un principal sur un objet, propriété comprise (répétable)")
	fl.StringArrayVar(&gpos, "unlink-gpo", nil, "« gpo>conteneur » : supprimer le lien d'une GPO (répétable)")
	fl.IntVar(&suggest, "suggest", 0, "proposer jusqu'à N coupures, dans l'ordre le plus rentable, avec le score et les comptes exposés après chacune")
	fl.StringVar(&format, "format", "text", "sortie : text ou json")
	fl.StringVar(&domain, "domain", "", "collecte de forêt : domaine à simuler")
	fl.StringVar(&rulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires")
	fl.StringVar(&identity, "identity", "", identityHelp)
	fl.StringArrayVar(&tier0OUs, "tier0-ou", nil, "DN d'une UO Tier 0 (répétable)")
	fl.StringArrayVar(&tier1OUs, "tier1-ou", nil, "DN d'une UO Tier 1 (répétable)")
	fl.StringArrayVar(&tier2OUs, "tier2-ou", nil, "DN d'une UO Tier 2 (répétable)")
	fl.StringArrayVar(&emergency, "emergency-account", nil, "compte de secours Tier 0 (répétable)")
	return cmd
}
