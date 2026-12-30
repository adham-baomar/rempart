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
