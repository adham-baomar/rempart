// internal/cli/doctor.go
//
// « rempart doctor » : contrôles préalables d'une collecte, avec exactement les
// options de « collect ».

package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/collector"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/doctor"
	"github.com/adham-baomar/rempart/internal/fsutil"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/snapcrypt"
)

func newDoctorCommand(a *app) *cobra.Command {
	var f collectFlags
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Vérifie, avant une collecte, les accès qu'elle utilisera",
		Long: `Essaie, en lecture seule et sans écrire de snapshot, chaque accès que
« collect » utiliserait avec les mêmes options : dossier de sortie, connexion,
certificat du DC, horloge, authentification, lectures LDAP, SYSVOL, registres
distants, SACL et sondes demandées.

Remplacez « collect » par « doctor » dans votre commande : les options sont les
mêmes. Pour chaque contrôle qui ne passe pas, le nombre de règles qui resteront
« non évaluées » est indiqué. Code de sortie 1 si un contrôle est en échec.

Avec --forest, seul le domaine donné est essayé. Le registre distant n'est
essayé que sur le DC interrogé.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return a.runDoctor(cmd, f) },
	}
	bindCollectFlags(cmd.Flags(), &f)
	return cmd
}

func (a *app) runDoctor(cmd *cobra.Command, f collectFlags) error {
	opts, err := f.toOptions()
	if err != nil {
		return err
	}
	to, err := snapcrypt.Recipients(f.encryptTo)
	if err != nil {
		return newUsageError("--encrypt-to : %v", err)
	}
	output := checkOutput(f.output, len(to) > 0)
	if err := resolveSecrets(&opts.Credentials, f.passwordStdin, a.secrets()); err != nil {
		return err
	}
	opts.ToolVersion = CurrentBuildInfo().Version
	opts.Dialer = a.dialer
	// Les journaux des collecteurs brouilleraient le tableau : seulement sur demande.
	if cmd.Flags().Changed("log-level") || a.opts.logFile != "" {
		opts.Logger = a.logger
	} else {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if a.webProbe != nil {
		opts.WebEnrollment.Probe = *a.webProbe
	}
	if a.doctorReaders != nil {
		a.doctorReaders(&opts)
	}

	rep, err := doctor.Run(cmd.Context(), doctor.Options{Options: opts, Why: skipReasons(f, opts)})
	if err != nil {
		return err
	}
	rep.Checks = append([]doctor.Check{output}, rep.Checks...)
	loaded, err := rules.Load(nil)
	if err != nil {
		return err
	}
	printDoctor(a.stdout, rep, loaded)
	if n := rep.Failures(); n > 0 {
		return fmt.Errorf("%d contrôle(s) en échec", n)
	}
	return nil
}

// skipReasons explique pourquoi une collecte est désactivée.
func skipReasons(f collectFlags, o collector.Options) doctor.Reasons {
	sspi := o.Credentials.Method == ldapc.AuthSSPI
	why := func(flags ...string) string {
		if !sspi {
			return "exige --auth sspi (Windows)"
		}
		for _, name := range flags {
			if name != "" {
				return "désactivé par " + name
			}
		}
		return ""
	}
	flag := func(set bool, name string) string {
		if set {
			return name
		}
		return ""
	}
	r := doctor.Reasons{
		Sysvol:     why(flag(f.noACL, "--no-acl"), flag(f.noSysvol, "--no-sysvol")),
		GPOContent: why(flag(f.noSysvol, "--no-sysvol"), flag(f.noGPOContent, "--no-gpo-content")),
		CARegistry: why(flag(f.noCARegistry, "--no-ca-registry")),
		DCRegistry: why(flag(f.noDCRegistry, "--no-dc-registry")),
		RPC:        "sonde non demandée (--probe rpc)",
	}
	if p, _ := f.selectProbes(); p.rpc && !sspi {
		r.RPC = "exige --auth sspi (Windows)"
	}
	return r
}

// checkOutput vérifie que le snapshot pourra être écrit, et protégé.
func checkOutput(output string, encrypted bool) doctor.Check {
	dir := "."
	if output != "" {
		dir = filepath.Dir(output)
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	c := doctor.Check{Name: "dossier de sortie", Status: doctor.OK, Detail: dir}
	tmp, err := os.CreateTemp(dir, ".rempart-doctor-*.tmp")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, fs.ErrNotExist) {
			c.Fix = "choisir un dossier existant et accessible en écriture avec -o"
		}
		c.Status, c.Detail = doctor.Failed, err.Error()
		return c
	}
	_ = tmp.Close()
	_ = os.Remove(tmp.Name())
	if !encrypted && !fsutil.InheritPermissions() {
		ok, err := canRestrictOutput(dir)
		switch {
		case err != nil:
			c.Status, c.Detail = doctor.Failed, err.Error()
		case !ok:
			c.Status, c.Detail = doctor.Failed, dir+" est sur un volume sans droits d'accès (FAT32, exFAT)"
			c.Fix = "chiffrer le snapshot (--encrypt-to) ou choisir un volume NTFS"
		}
	}
	return c
}

var doctorMarks = map[doctor.Status]string{
	doctor.OK: "OK       ", doctor.Warning: "ATTENTION", doctor.Failed: "ÉCHEC    ", doctor.Skipped: "IGNORÉ   ",
}

func printDoctor(w io.Writer, rep *doctor.Report, loaded []*rules.Rule) {
	for _, c := range rep.Checks {
		fmt.Fprintf(w, "  %s  %s : %s\n", doctorMarks[c.Status], c.Name, c.Detail)
		if n := unevaluated(loaded, c.Missing); n > 0 {
			fmt.Fprintf(w, "             %d règle(s) non évaluée(s)\n", n)
		}
		if c.Fix != "" {
			fmt.Fprintf(w, "             → %s\n", c.Fix)
		}
	}
	fmt.Fprintln(w)
	if rep.Blocked {
		fmt.Fprintln(w, "La collecte ne peut pas démarrer : corriger l'échec ci-dessus, puis relancer doctor.")
		return
	}
	var missing []string
	for s := range rep.Missing() {
		missing = append(missing, s)
	}
	slices.Sort(missing)
	fmt.Fprintf(w, "La collecte peut démarrer. Faute de ces accès, %d règle(s) sur %d ne seront pas évaluées ;\nl'analyse peut en ajouter (UO de tiering absentes, objet illisible).\n",
		unevaluated(loaded, missing), len(loaded))
}

// unevaluated compte les règles qui ne pourront pas être évaluées faute des
// sources manquantes.
func unevaluated(loaded []*rules.Rule, missing []string) int {
	gone := func(s string) bool { return slices.Contains(missing, s) }
	// Le durcissement des DC se lit au registre ou dans les GPO : il manque
	// seulement si les deux manquent (voir enrich.dcHardeningUnavailable).
	noDCHardening := gone(model.SourceRPCDCRegistry) && gone(model.SourceSMBGPOContent)
	n := 0
	for _, r := range loaded {
		if slices.ContainsFunc(r.Target.Requires, gone) || (noDCHardening && r.Target.Collection == "dc_hardening") {
			n++
		}
	}
	return n
}
