// internal/cli/drift_test.go
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	"github.com/adham-baomar/rempart/internal/drift"
)

func driftCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, append([]string{"drift"}, args...))
	return code, out.String(), errb.String()
}

func TestDriftCommand(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}

	out := filepath.Join(dir, "derive.json")
	code, stdout, stderr := driftCLI(t, snap, snap, "-o", out)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, stderr)
	}
	for _, w := range []string{"Dérive du Tier 0", "Aucun changement"} {
		if !strings.Contains(stdout, w) {
			t.Errorf("sortie sans %q :\n%s", w, stdout)
		}
	}
	if !strings.Contains(stderr, "identiques") {
		t.Errorf("comparaison à lui-même non signalée : %s", stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep drift.Report
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.DriftVersion != drift.Version || rep.Reference.SHA256 == "" || rep.Current.File != "snap.json" || rep.Reference.Tier0 == 0 {
		t.Errorf("rapport : %+v", rep)
	}

	if code, _, _ = driftCLI(t, snap); code != ExitUsage {
		t.Errorf("un seul argument : %d", code)
	}
	if code, _, _ = driftCLI(t, snap, snap, "--format", "html"); code != ExitUsage {
		t.Errorf("format inconnu : %d", code)
	}
}

func TestDriftSignedReferenceAndExitCode(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "reference.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}
	// Le domaine simulé n'a ni SYSVOL ni registre : ces éléments non
	// comparables suffisent à faire échouer --fail-on-change.
	if code, _, e := driftCLI(t, snap, snap, "--fail-on-change"); code != ExitRegression || !strings.Contains(e, "non comparable") {
		t.Errorf("--fail-on-change : %d %s", code, e)
	}

	key := filepath.Join(dir, "cle")
	t.Setenv(envKeyPassphrase, "une phrase assez longue")
	if code, _, e := run(t, "keygen", "--sign", "-o", key); code != ExitOK {
		t.Fatalf("keygen : %s", e)
	}
	if code, _, e := driftCLI(t, snap, snap, "--reference-signers", key+".pub"); code != ExitError || !strings.Contains(e, "non vérifiée") {
		t.Errorf("référence non signée acceptée : %d %s", code, e)
	}
	if code, _, e := run(t, "sign", snap, "--key", key); code != ExitOK {
		t.Fatalf("sign : %s", e)
	}
	code, out, e := driftCLI(t, snap, snap, "--reference-signers", key+".pub")
	if code != ExitOK || !strings.Contains(out, "Référence signée par") {
		t.Fatalf("référence signée : %d %s %s", code, out, e)
	}
	b, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snap, append(b, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := driftCLI(t, snap, snap, "--reference-signers", key+".pub"); code != ExitError {
		t.Errorf("référence modifiée acceptée : %d", code)
	}
}
