// internal/cli/ui.go
//
// Commande « rempart ui » : interface locale dans le navigateur (v4.0).
package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/ui"
)

// openBrowser est remplacée dans les tests.
var openBrowser = ui.OpenBrowser

func newUICommand(a *app) *cobra.Command {
	var o ui.Options
	var noBrowser bool
	var dnsServer, caFile string
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "Interface dans le navigateur : collecter, analyser et explorer les résultats",
		Long: `Démarre un serveur local, sur 127.0.0.1 seulement, et ouvre le navigateur.
Aucune ressource externe, aucun accès Internet, aucun mot de passe dans la
page : la collecte utilise la session Windows (SSPI) ou un ticket Kerberos
déjà obtenu (kinit). L'interface ne lit et n'écrit que dans le dossier de travail (--dir).

L'adresse affichée porte un jeton à usage unique : pour rouvrir l'interface
après avoir fermé le navigateur sans garder la session, relancez la commande.
Ctrl+C arrête le serveur ; il s'arrête aussi seul après --idle-timeout.

  rempart ui
  rempart ui --dir C:\Audit --emergency-account brk-glass-t0`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.Port < 0 || o.Port > 65535 {
				return newUsageError("--port : 0 à 65535")
			}
			o.Version = CurrentBuildInfo().Version
			o.Log = cmd.ErrOrStderr()
			o.Collector = &uiCollector{a: a, dnsServer: dnsServer, caFile: caFile}
			// La phrase de passe est demandée une fois, dans le terminal.
			if o.Identity != "" {
				ask := newOpener(o.Identity, a.secrets(), nil).Passphrase
				var mu sync.Mutex
				var cached string
				o.Passphrase = func() (string, error) {
					mu.Lock()
					defer mu.Unlock()
					if cached != "" {
						return cached, nil
					}
					pw, err := ask()
					cached = pw
					return pw, err
				}
			}
			srv, err := ui.New(o)
			if err != nil {
				return newUsageError("%v", err)
			}
			url := srv.URL()
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Interface Rempart, dossier de travail : %s\n", srv.Dir())
			fmt.Fprintf(out, "Adresse (usage unique) : %s\n", url)
			fmt.Fprintln(out, "Ctrl+C pour arrêter.")
			if !noBrowser {
				if err := openBrowser(url); err != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "rempart : navigateur non ouvert (%v) : copiez l'adresse ci-dessus\n", err)
				}
			}
			// Ctrl+C est la façon normale de fermer l'interface.
			if err := srv.Serve(cmd.Context()); err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&o.Dir, "dir", ".", "dossier de travail (snapshots, exceptions, exports)")
	fl.IntVar(&o.Port, "port", 0, "port local (0 : choisi par le système)")
	fl.StringVar(&dnsServer, "dns-server", "", "collecte : serveur DNS à interroger (DNS de l'AD)")
	fl.StringVar(&caFile, "ca-file", "", "collecte : certificat(s) PEM de la CA interne")
	fl.BoolVar(&noBrowser, "no-browser", false, "ne pas ouvrir le navigateur : afficher seulement l'adresse")
	fl.DurationVar(&o.IdleTimeout, "idle-timeout", 30*time.Minute, "arrêt après cette durée sans activité (0 : jamais)")
	fl.StringArrayVar(&o.Emergency, "emergency-account", nil, "compte de secours Tier 0 proposé par défaut (répétable)")
	fl.StringVar(&o.Identity, "identity", "", identityHelp)
	fl.StringVar(&o.RulesDir, "rules-dir", "", "répertoire de règles YAML supplémentaires")
	fl.StringVar(&o.ExceptionSigners, "exceptions-signers", "", "clé publique (.pub) ou liste allowed_signers : exige que tout fichier d'exceptions choisi soit signé")
	fl.StringVar(&o.ReferenceSigners, "reference-signers", "", "clé publique ou liste allowed_signers : exige que la référence comparée soit signée")
	fl.StringVar(&o.PatchTable, "patch-table", "", "table signée des correctifs des DC, à la place de la table intégrée")
	fl.StringVar(&o.PatchSigners, "patch-signers", "", "clé publique ou liste allowed_signers qui vérifie <patch-table>.sig")
	return cmd
}
