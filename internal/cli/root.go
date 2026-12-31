// internal/cli/root.go
//
// Commande racine de rempart : options globales (journalisation) et codes de
// sortie. Les sous-commandes (collect, analyze, audit, diff, rules) seront
// ajoutées phase par phase dans des fichiers distincts de ce package.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/fsutil"
)

// Codes de sortie stables, documentés pour l'automatisation (CI, tâches planifiées).
const (
	ExitOK          = 0 // succès
	ExitError       = 1 // erreur d'exécution (connexion, lecture, écriture du rapport…)
	ExitUsage       = 2 // arguments ou options invalides
	ExitRegression  = 3 // diff --fail-on-regression ou drift --fail-on-change
	ExitInterrupted = 130
)

// usageError marque une erreur imputable à l'utilisateur (mauvais argument),
// afin de renvoyer ExitUsage plutôt que ExitError.
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

func newUsageError(format string, a ...any) error {
	return usageError{err: fmt.Errorf(format, a...)}
}

// globalOptions regroupe les options valables pour toutes les sous-commandes.
type globalOptions struct {
	logLevel     string
	logFormat    string
	logFile      string
	inheritPerms bool
}

// app porte l'état partagé entre les sous-commandes pour une exécution.
type app struct {
	opts globalOptions
	// Points d'injection pour les tests (nil = comportement réel).
	dialer collector.Dialer
	// webProbe : remplace les options de la sonde d'inscription web (tests).
	webProbe *adcsweb.Options
	// doctorReaders : remplace les lecteurs natifs de « doctor » (tests).
	doctorReaders func(*collector.Options)
	secretSrc     *secretSource
	stdout        io.Writer
	stderr        io.Writer
	logger        *slog.Logger
	logSink       io.Closer // fichier de log éventuel, fermé en fin d'exécution
}

// Execute construit l'arbre de commandes, l'exécute et traduit le résultat
// en code de sortie. Les flux sont injectés pour permettre les tests.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return executeApp(ctx, &app{stdout: stdout, stderr: stderr}, args)
}

func (a *app) secrets() secretSource {
	if a.secretSrc != nil {
		return *a.secretSrc
	}
	return defaultSecretSource(a.stderr)
}

func executeApp(ctx context.Context, a *app, args []string) int {
	stdout, stderr := a.stdout, a.stderr
	root := newRootCommand(a)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	if a.logSink != nil {
		_ = a.logSink.Close()
	}
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, context.Canceled) || ctx.Err() != nil:
		fmt.Fprintln(stderr, "rempart : interrompu")
		return ExitInterrupted
	case errors.As(err, new(regressionError)):
		fmt.Fprintf(stderr, "rempart : %v\n", err)
		return ExitRegression
	case isUsageError(err):
		fmt.Fprintf(stderr, "rempart : %v\n", err)
		fmt.Fprintln(stderr, "Voir « rempart --help ».")
		return ExitUsage
	default:
		fmt.Fprintf(stderr, "rempart : %v\n", err)
		return ExitError
	}
}

func isUsageError(err error) bool {
	var ue usageError
	var ie *svc.InputError
	if errors.As(err, &ue) || errors.As(err, &ie) {
		return true
	}
	// Cobra renvoie des erreurs non typées pour les options et commandes inconnues.
	msg := err.Error()
	return strings.HasPrefix(msg, "unknown command") ||
		strings.HasPrefix(msg, "unknown flag") ||
		strings.HasPrefix(msg, "unknown shorthand flag") ||
		strings.HasPrefix(msg, "invalid argument") ||
		strings.Contains(msg, "flag needs an argument") ||
		strings.Contains(msg, "accepts ") // erreurs cobra.ExactArgs / MaximumNArgs
}

func newRootCommand(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rempart",
		Short: "Audit de sécurité Active Directory et AD CS, en lecture seule",
		Long: `Rempart audite la sécurité d'une forêt Active Directory et de son
infrastructure de clés publiques (AD CS) depuis un poste d'administration,
sans agent et sans aucune écriture dans l'annuaire.

Les constats sont évalués par des règles YAML, notés de 0 à 100 selon les
niveaux de maturité ANSSI, et restitués en HTML, JSON ou SARIF.`,
		SilenceUsage:  true, // pas de pavé d'aide sur une erreur d'exécution
		SilenceErrors: true, // Execute affiche l'erreur une seule fois
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			fsutil.SetInheritPermissions(a.opts.inheritPerms)
			return a.setupLogging()
		},
	}
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return usageError{err: err}
	})

	f := cmd.PersistentFlags()
	f.StringVar(&a.opts.logLevel, "log-level", "info", "niveau de journalisation : debug, info, warn, error")
	f.StringVar(&a.opts.logFormat, "log-format", "text", "format des journaux : text ou json")
	f.StringVar(&a.opts.logFile, "log-file", "", "écrit les journaux dans ce fichier au lieu de la sortie d'erreur")

	f.BoolVar(&a.opts.inheritPerms, "inherit-permissions", false, "Windows : les fichiers écrits héritent des droits du dossier au lieu d'être réservés au compte courant")

	cmd.AddCommand(newVersionCommand(a), newWizardCommand(a), newDoctorCommand(a), newCollectCommand(a), newInspectCommand(a), newAnalyzeCommand(a), newSimulateCommand(a), newExportCommand(a), newEntraCommand(a), newTimestampCommand(a), newDiffCommand(a), newDriftCommand(a), newRulesCommand(a), newMergeCommand(a), newKeygenCommand(a), newSignCommand(a), newVerifyCommand(a), newUICommand(a))
	return cmd
}

// setupLogging configure slog selon les options globales et l'installe comme
// journal par défaut, pour que les packages internes puissent l'utiliser.
func (a *app) setupLogging() error {
	var level slog.Level
	if err := level.UnmarshalText([]byte(a.opts.logLevel)); err != nil {
		return newUsageError("niveau de journalisation invalide %q (attendu : debug, info, warn, error)", a.opts.logLevel)
	}

	var w io.Writer = a.stderr
	if a.opts.logFile != "" {
		file, err := fsutil.OpenAppend(a.opts.logFile)
		if err != nil {
			return fmt.Errorf("ouverture du fichier de log : %w", err)
		}
		w, a.logSink = file, file
	}

	hopts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	switch strings.ToLower(a.opts.logFormat) {
	case "text":
		h = slog.NewTextHandler(w, hopts)
	case "json":
		h = slog.NewJSONHandler(w, hopts)
	default:
		return newUsageError("format de journalisation invalide %q (attendu : text ou json)", a.opts.logFormat)
	}
	a.logger = slog.New(h)
	slog.SetDefault(a.logger)
	return nil
}
