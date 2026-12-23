// internal/cli/exceptions_test.go
package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAnalyzeExceptions(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}
	base := filepath.Join(dir, "base.json")
	if code, _, e := analyzeCLI(t, snap, "-o", base); code != ExitOK {
		t.Fatalf("analyse : %s", e)
	}
	baseRep := readJSONFile(t, base)

	// Une règle en défaut : on accepte tous ses objets, nommément.
	var ruleID string
	var objects []string
	inMatrix := map[string]bool{}
	for _, q := range baseRep["compliance"].(map[string]any)["requirements"].([]any) {
		for _, r := range q.(map[string]any)["rules"].([]any) {
			inMatrix[r.(map[string]any)["id"].(string)] = true
		}
	}
	for _, f := range baseRep["findings"].([]any) {
		m := f.(map[string]any)
		if m["status"] == "fail" && len(m["matches"].([]any)) > 0 && inMatrix[m["rule_id"].(string)] {
			ruleID = m["rule_id"].(string)
			for _, x := range m["matches"].([]any) {
				objects = append(objects, x.(map[string]any)["object"].(string))
			}
			break
		}
	}
	if ruleID == "" {
		t.Fatal("aucun défaut dans le domaine simulé")
	}
	today := time.Now().UTC()
	quoted := make([]string, len(objects))
	for i, o := range objects {
		quoted[i] = fmt.Sprintf("%q", o)
	}
	excPath := filepath.Join(dir, "exceptions.yaml")
	doc := fmt.Sprintf(`version: 1
exceptions:
  - id: EXC-001
    rule: %s
    objects: [%s]
    justification: Risque accepté pour le test.
    approved_by: RSSI
    approved_on: %s
    expires: %s
  - id: EXC-002
    rule: %s
    objects: [objet-inexistant]
    justification: Doit être signalée périmée.
    approved_by: RSSI
    approved_on: %s
    expires: %s
`, ruleID, strings.Join(quoted, ", "), today.Format("2006-01-02"), today.AddDate(0, 6, 0).Format("2006-01-02"),
		ruleID, today.Format("2006-01-02"), today.AddDate(0, 6, 0).Format("2006-01-02"))
	if err := os.WriteFile(excPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	accJSON := filepath.Join(dir, "acc.json")
	matrix := filepath.Join(dir, "matrice.csv")
	csvPath := filepath.Join(dir, "defauts.csv")
	htmlPath := filepath.Join(dir, "rapport.html")
	sarifPath := filepath.Join(dir, "rapport.sarif")
	code, out, errOut := analyzeCLI(t, snap, "--exceptions", excPath, "-o", accJSON, "--matrix-csv", matrix,
		"--csv", csvPath, "--html", htmlPath, "--sarif", sarifPath)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
	for _, want := range []string{"Score avec exceptions", "[ACCEPTÉ EXC-001", "EXC-002 périmée", "Exceptions : "} {
		if !strings.Contains(out, want) {
			t.Errorf("sortie sans %q :\n%s", want, out)
		}
	}

	rep := readJSONFile(t, accJSON)
	sc, base0 := rep["score"].(map[string]any), baseRep["score"].(map[string]any)
	if sc["score"] != base0["score"] || sc["level"] != base0["level"] {
		t.Errorf("le score mesuré doit rester celui du rapport sans exceptions : %v / %v", sc, base0)
	}
	with := rep["score_with_exceptions"].(map[string]any)
	if with["score"].(float64) < sc["score"].(float64) {
		t.Errorf("score avec exceptions %v < score mesuré %v", with["score"], sc["score"])
	}
	exc := rep["exceptions"].(map[string]any)
	if exc["accepted_objects"] != float64(len(objects)) || exc["stale"] != float64(1) || exc["active"] != float64(1) {
		t.Errorf("section exceptions : %v", exc)
	}
	for _, f := range rep["findings"].([]any) {
		m := f.(map[string]any)
		if m["rule_id"] != ruleID {
			continue
		}
		if m["status"] != "fail" || len(m["matches"].([]any)) != len(objects) || m["fully_accepted"] != true {
			t.Errorf("le défaut accepté ne doit pas être masqué : %v", m["status"])
		}
	}

	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if m := read(matrix); !strings.Contains(m, ";accepté;") || !strings.Contains(m, "EXC-001") || !strings.Contains(m, "accepte;exception") {
		t.Errorf("matrice sans statut accepté :\n%.600s", m)
	}
	if c := read(csvPath); !strings.Contains(c, ";oui;EXC-001;RSSI;") {
		t.Errorf("CSV des défauts sans exception :\n%.600s", c)
	}
	if h := read(htmlPath); !strings.Contains(h, "Exceptions (acceptations de risque)") || !strings.Contains(h, "Avec exceptions") {
		t.Error("HTML sans section d'exceptions")
	}
	if s := read(sarifPath); !strings.Contains(s, `"suppressions"`) || !strings.Contains(s, `"accepted"`) {
		t.Error("SARIF sans suppression")
	}

	// diff : l'exception ne masque rien.
	if code, out, _ := diffCLI(t, base, accJSON, "--fail-on-regression"); code != ExitOK || strings.Contains(out, "NOUVEAU DÉFAUT") {
		t.Errorf("base -> avec exceptions : %d\n%s", code, out)
	}
	// Régression masquée par une exception ? Rapport ancien où la règle était conforme.
	for _, f := range baseRep["findings"].([]any) {
		if m := f.(map[string]any); m["rule_id"] == ruleID {
			m["status"], m["matches"] = "pass", []any{}
		}
	}
	b, _ := json.Marshal(baseRep)
	older := filepath.Join(dir, "ancien.json")
	if err := os.WriteFile(older, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := diffCLI(t, older, accJSON, "--fail-on-regression"); code != ExitRegression || !strings.Contains(errOut, "régression") {
		t.Errorf("une exception a masqué une régression : %d %s", code, errOut)
	}
}

func TestAnalyzeExceptionsInvalid(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("version: 1\nexceptions:\n  - id: X\n    rule: RMP-PRIV-004\n"), 0o600)
	code, _, errOut := analyzeCLI(t, snap, "--exceptions", bad)
	if code != ExitUsage || !strings.Contains(errOut, "objects obligatoire") || !strings.Contains(errOut, "justification obligatoire") {
		t.Errorf("fichier invalide : %d %s", code, errOut)
	}
	if code, _, _ := analyzeCLI(t, snap, "--exceptions", filepath.Join(dir, "absent.yaml")); code != ExitUsage {
		t.Errorf("fichier absent : %d", code)
	}
}
