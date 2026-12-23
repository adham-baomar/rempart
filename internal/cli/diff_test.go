// internal/cli/diff_test.go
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
)

func diffCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, append([]string{"diff"}, args...))
	return code, out.String(), errb.String()
}

// twoReports produit un rapport du domaine simulé, puis une copie où une règle
// en défaut est corrigée et un objet apparaît sur une autre règle.
func twoReports(t *testing.T) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}
	oldPath := filepath.Join(dir, "ancien.json")
	if code, _, e := analyzeCLI(t, snap, "-o", oldPath); code != ExitOK {
		t.Fatalf("analyse : %s", e)
	}

	b, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep map[string]any
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	for _, f := range rep["findings"].([]any) {
		m := f.(map[string]any)
		switch m["rule_id"] {
		case "RMP-PROTO-002": // corrigé
			m["status"], m["matches"] = "pass", []any{}
		case "RMP-PRIV-006": // nouveau défaut
			m["status"], m["matches"] = "fail", []any{map[string]any{"object": "DnsAdmins", "tier0": false, "fields": map[string]any{}, "message": "1 membre"}}
		}
	}
	b, _ = json.Marshal(rep)
	newPath := filepath.Join(dir, "nouveau.json")
	if err := os.WriteFile(newPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, oldPath, newPath
}

func TestDiffCommand(t *testing.T) {
	dir, oldPath, newPath := twoReports(t)

	code, out, errOut := diffCLI(t, oldPath, newPath)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
	for _, w := range []string{"Domaine corp.test", "[NOUVEAU DÉFAUT] RMP-PRIV-006", "+ DnsAdmins", "[CORRIGÉ] RMP-PROTO-002"} {
		if !strings.Contains(out, w) {
			t.Errorf("sortie sans %q :\n%s", w, out)
		}
	}

	if code, _, errOut = diffCLI(t, oldPath, newPath, "--fail-on-regression"); code != ExitRegression || !strings.Contains(errOut, "régression") {
		t.Errorf("--fail-on-regression : %d %s", code, errOut)
	}
	if code, _, _ = diffCLI(t, oldPath, oldPath, "--fail-on-regression"); code != ExitOK {
		t.Errorf("sans régression : %d", code)
	}

	jsonPath := filepath.Join(dir, "diff.json")
	code, out, _ = diffCLI(t, oldPath, newPath, "--format", "json", "-o", jsonPath)
	var d map[string]any
	if code != ExitOK || json.Unmarshal([]byte(out), &d) != nil || d["diff_version"] != float64(2) {
		t.Fatalf("JSON : %d %s", code, out)
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Error(err)
	}

	// Erreurs d'usage : fichier absent, snapshot au lieu d'un rapport, format inconnu.
	snap := filepath.Join(dir, "snap.json")
	if code, _, _ := diffCLI(t, oldPath, filepath.Join(dir, "absent.json")); code != ExitUsage {
		t.Errorf("fichier absent : %d", code)
	}
	if code, _, e := diffCLI(t, oldPath, snap); code != ExitError || !strings.Contains(e, "rempart analyze -o") {
		t.Errorf("snapshot : %d %s", code, e)
	}
	if code, _, _ := diffCLI(t, oldPath, newPath, "--format", "xml"); code != ExitUsage {
		t.Errorf("format : %d", code)
	}
}

func TestDiffDomainMismatch(t *testing.T) {
	dir, oldPath, newPath := twoReports(t)
	b, _ := os.ReadFile(newPath)
	other := filepath.Join(dir, "autre.json")
	if err := os.WriteFile(other, []byte(strings.ReplaceAll(string(b), `"corp.test"`, `"autre.test"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := diffCLI(t, oldPath, other); code != ExitUsage || !strings.Contains(e, "--force") {
		t.Errorf("domaine différent : %d %s", code, e)
	}
	if code, _, _ := diffCLI(t, oldPath, other, "--force"); code != ExitOK {
		t.Errorf("--force : %d", code)
	}
}

func TestAnalyzeSARIF(t *testing.T) {
	dir, _, _ := twoReports(t)
	snap := filepath.Join(dir, "snap.json")
	sarif := filepath.Join(dir, "r.sarif")
	code, out, _ := analyzeCLI(t, snap, "--sarif", sarif)
	if code != ExitOK || !strings.Contains(out, "Export SARIF : "+sarif) {
		t.Fatalf("--sarif : %d %s", code, out)
	}
	b, err := os.ReadFile(sarif)
	if err != nil || !strings.Contains(string(b), `"version": "2.1.0"`) {
		t.Fatalf("SARIF : %v", err)
	}
	if code, out, _ = analyzeCLI(t, snap, "--format", "sarif"); code != ExitOK || !strings.Contains(out, `"ruleId": "RMP-PROTO-002"`) {
		t.Errorf("--format sarif : %d", code)
	}
	if code, _, _ = analyzeCLI(t, snap, "--html", sarif, "--sarif", sarif); code != ExitUsage {
		t.Errorf("même fichier : %d", code)
	}
}
