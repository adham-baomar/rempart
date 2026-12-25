// internal/cli/analyze_test.go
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

func analyzeCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, append([]string{"analyze"}, args...))
	return code, out.String(), errb.String()
}

func TestAnalyzeSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, errOut := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", path); code != ExitOK {
		t.Fatalf("collecte : %d %s", code, errOut)
	}

	code, out, errOut := analyzeCLI(t, path)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
	// Domaine simulé : politique de mots de passe vide (longueur 0, pas de
	// verrouillage) et quota de comptes ordinateurs par défaut absent.
	for _, want := range []string{"Score ", "niveau de maturité", "Comptes privilégiés", "Protocoles et GPO",
		"Domaine corp.test", "127 règles", "RMP-KRB-001", "RMP-PKI-001", "conforme",
		"[DÉFAUT] RMP-PROTO-002", "[DÉFAUT] RMP-PROTO-004", "Gains rapides",
		"Tiering détecté", "Tier 1 non analysé : aucune UO Tier 1", "[non évaluée] RMP-ACL-009", "[non évaluée] RMP-ACL-011"} {
		if !strings.Contains(out, want) {
			t.Errorf("sortie sans %q :\n%s", want, out)
		}
	}

	code, out, _ = analyzeCLI(t, path, "--format", "json")
	var rep map[string]any
	if code != ExitOK || json.Unmarshal([]byte(out), &rep) != nil || rep["report_version"] != float64(1) {
		t.Fatalf("JSON : %d %s", code, out)
	}
	repPath := filepath.Join(dir, "rapport.json")
	if code, out, _ = analyzeCLI(t, path, "-o", repPath); code != ExitOK || !strings.Contains(out, "Rapport JSON") {
		t.Fatalf("--output : %d %s", code, out)
	}
	if _, err := os.Stat(repPath); err != nil {
		t.Fatal(err)
	}
	htmlPath := filepath.Join(dir, "rapport.html")
	if code, out, _ = analyzeCLI(t, path, "--html", htmlPath); code != ExitOK || !strings.Contains(out, "Rapport HTML : "+htmlPath) {
		t.Fatalf("--html : %d %s", code, out)
	}
	if b, err := os.ReadFile(htmlPath); err != nil || !strings.Contains(string(b), `id="RMP-PROTO-002"`) {
		t.Fatalf("rapport HTML : %v", err)
	}
	if code, out, _ = analyzeCLI(t, path, "--format", "html"); code != ExitOK || !strings.HasPrefix(out, "<!DOCTYPE html>") {
		t.Fatalf("--format html : %d", code)
	}
	if code, _, _ := analyzeCLI(t, path, "-o", repPath, "--html", repPath); code != ExitUsage {
		t.Errorf("même fichier : %d", code)
	}
	// UO Tier 1 imposée mais absente du snapshot : avertissement et règles non évaluées.
	if code, out, _ = analyzeCLI(t, path, "--tier1-ou", "OU=T1,DC=corp,DC=test"); code != ExitOK ||
		!strings.Contains(out, "UO introuvable") || !strings.Contains(out, "aucune des UO données par --tier1-ou") {
		t.Fatalf("--tier1-ou : %d %s", code, out)
	}
	if code, out, _ = analyzeCLI(t, path, "--format", "json"); code != ExitOK || !strings.Contains(out, `"tiering"`) {
		t.Fatalf("JSON sans tiering : %d", code)
	}
	csvPath := filepath.Join(dir, "defauts.csv")
	if code, out, _ = analyzeCLI(t, path, "--csv", csvPath); code != ExitOK || !strings.Contains(out, "Export CSV : "+csvPath) {
		t.Fatalf("--csv : %d %s", code, out)
	}
	if b, err := os.ReadFile(csvPath); err != nil || !strings.HasPrefix(string(b), "\uFEFFdomaine;date_collecte;regle;") ||
		!strings.Contains(string(b), ";RMP-PROTO-002;") {
		t.Fatalf("export CSV : %v\n%s", err, b)
	}
	if code, out, _ = analyzeCLI(t, path, "--format", "csv", "--csv-delimiter", ",", "--csv-no-bom"); code != ExitOK ||
		!strings.HasPrefix(out, "domaine,date_collecte,regle,") {
		t.Fatalf("--format csv : %d %s", code, out)
	}
	matrixPath := filepath.Join(dir, "matrice.csv")
	if code, out, _ = analyzeCLI(t, path, "--matrix-csv", matrixPath); code != ExitOK || !strings.Contains(out, "Matrice de conformité : "+matrixPath) {
		t.Fatalf("--matrix-csv : %d %s", code, out)
	}
	if b, err := os.ReadFile(matrixPath); err != nil || !strings.HasPrefix(string(b), "\uFEFFdomaine;date_collecte;referentiel;exigence;") ||
		!strings.Contains(string(b), "vuln1_spn_priv") || !strings.Contains(string(b), "cis-ws2022-dc:") {
		t.Fatalf("matrice CSV : %v\n%.400s", err, b)
	}
	if code, _, _ := analyzeCLI(t, path, "--csv", matrixPath, "--matrix-csv", matrixPath); code != ExitUsage {
		t.Errorf("fichiers identiques : code %d", code)
	}
	if code, _, _ := analyzeCLI(t, path, "--csv", csvPath, "--sarif", csvPath); code != ExitUsage {
		t.Errorf("même fichier CSV/SARIF : %d", code)
	}
	if code, _, _ := analyzeCLI(t, path, "--csv-delimiter", "|"); code != ExitUsage {
		t.Errorf("séparateur invalide : %d", code)
	}

	// Règle externe invalide : erreur explicite.
	rdir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rdir, "x.yaml"), []byte("id: RMP-KRB-999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := analyzeCLI(t, path, "--rules-dir", rdir); code != ExitError || !strings.Contains(errOut, "x.yaml") {
		t.Errorf("règle invalide : %d %s", code, errOut)
	}
	if code, _, _ := analyzeCLI(t, path, "--rules-dir", filepath.Join(dir, "absent")); code != ExitUsage {
		t.Errorf("répertoire absent : %d", code)
	}
	if code, _, _ := analyzeCLI(t, path, "--format", "xml"); code != ExitUsage {
		t.Errorf("format inconnu : %d", code)
	}
}
