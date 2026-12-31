// internal/cli/ui_collect.go
//
// Collecte et diagnostic lancés depuis « rempart ui » : mêmes options par
// défaut, même code et mêmes fichiers que « collect » et « doctor ».

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/pflag"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/doctor"
	"github.com/adham-baomar/rempart/internal/fsutil"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/ui"
)

type uiCollector struct {
	a                 *app
	dnsServer, caFile string
}

// Auths : seulement des méthodes sans mot de passe.
func (u *uiCollector) Auths() []string {
	if runtime.GOOS == "windows" {
		return []string{"sspi", "kerberos"}
	}
	return []string{"kerberos"}
}

// DefaultDomain : domaine de la session Windows.
func (u *uiCollector) DefaultDomain() string {
	return strings.ToLower(os.Getenv("USERDNSDOMAIN"))
}

// options part des valeurs par défaut de « collect ». Aucun secret n'est lu :
// ni variable d'environnement, ni saisie.
func (u *uiCollector) options(req ui.CollectRequest) (collectFlags, collector.Options, error) {
	var f collectFlags
	bindCollectFlags(pflag.NewFlagSet("collect", pflag.ContinueOnError), &f)
	f.domain, f.server, f.auth, f.forest, f.probes = req.Domain, req.Server, req.Auth, req.Forest, req.Probes
	f.dnsServer, f.caFile = u.dnsServer, u.caFile
	opts, err := f.toOptions()
	if err != nil {
		return f, opts, &svc.InputError{Err: err}
	}
	opts.ToolVersion = CurrentBuildInfo().Version
	opts.Dialer = u.a.dialer
	if u.a.webProbe != nil {
		opts.WebEnrollment.Probe = *u.a.webProbe
	}
	return f, opts, nil
}

// Doctor : mêmes contrôles que « rempart doctor ».
func (u *uiCollector) Doctor(ctx context.Context, req ui.CollectRequest, dir string) (ui.DoctorResult, error) {
	var res ui.DoctorResult
	f, opts, err := u.options(req)
	if err != nil {
		return res, err
	}
	opts.Logger = slog.New(slog.DiscardHandler)
	if u.a.doctorReaders != nil {
		u.a.doctorReaders(&opts)
	}
	rep, err := doctor.Run(ctx, doctor.Options{Options: opts, Why: skipReasons(f, opts)})
	if err != nil {
		return res, err
	}
	loaded, err := rules.Load(nil)
	if err != nil {
		return res, err
	}
	output := checkOutput(filepath.Join(dir, "snapshot.json"), false)
	for _, c := range append([]doctor.Check{output}, rep.Checks...) {
		res.Checks = append(res.Checks, ui.DoctorCheck{
			Name: c.Name, Status: string(c.Status), Detail: c.Detail, Fix: c.Fix,
			Unevaluated: unevaluated(loaded, c.Missing),
		})
	}
	var missing []string
	for s := range rep.Missing() {
		missing = append(missing, s)
	}
	res.Blocked, res.Rules = rep.Blocked, len(loaded)
	if !rep.Blocked {
		res.Unevaluated = unevaluated(loaded, missing)
	}
	return res, nil
}

// warnLines transmet chaque avertissement journalisé, une ligne à la fois.
type warnLines func(string)

func (w warnLines) Write(b []byte) (int, error) {
	w(strings.TrimRight(string(b), "\n"))
	return len(b), nil
}

// Collect écrit dans dir le même snapshot, protégé de la même façon, que
// « collect » sans -o.
func (u *uiCollector) Collect(ctx context.Context, req ui.CollectRequest, dir string, progress func(collector.Step), warn func(string)) (string, string, error) {
	f, opts, err := u.options(req)
	if err != nil {
		return "", "", err
	}
	if !fsutil.InheritPermissions() {
		ok, err := canRestrictOutput(dir)
		if err != nil {
			return "", "", fmt.Errorf("vérification des droits de %s : %w", dir, err)
		}
		if !ok {
			return "", "", svc.Invalid("%s est sur un volume sans droits d'accès (FAT32, exFAT) : lancer « rempart ui » avec un dossier NTFS", dir)
		}
	}
	opts.Progress = progress
	opts.Logger = slog.New(slog.NewTextHandler(warnLines(warn), &slog.HandlerOptions{
		Level: slog.LevelWarn,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))

	var summary strings.Builder
	if f.forest {
		b, err := collector.RunForest(ctx, collector.ForestOptions{Options: opts})
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		if b == nil {
			return "", "", err
		}
		name := defaultForestName(b)
		out := filepath.Join(dir, name)
		if werr := writeJSONFile(out, func(w io.Writer) error { return b.WriteJSON(w, false) }, false); werr != nil {
			return "", "", werr
		}
		printForestSummary(&summary, b, out)
		return name, summary.String(), err
	}
	snap, err := collector.Run(ctx, opts)
	// Annulée : pas de snapshot incomplet sur le disque.
	if ctx.Err() != nil {
		return "", "", ctx.Err()
	}
	if snap == nil {
		if err == nil {
			err = errors.New("collecte sans résultat")
		}
		return "", "", err
	}
	name := defaultSnapshotName(snap)
	out := filepath.Join(dir, name)
	if werr := writeSnapshotFile(out, snap, false, false); werr != nil {
		return "", "", werr
	}
	printCollectSummary(&summary, snap, out)
	return name, summary.String(), err
}
