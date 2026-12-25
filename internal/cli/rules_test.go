// internal/cli/rules_test.go
//
// « rempart rules » : liste texte, JSON, règle externe invalide, et
// vérification que docs/RULES.md correspond aux règles intégrées.
// Régénérer la documentation : RMP_UPDATE_DOCS=1 go test ./internal/cli -run TestRulesDoc
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesText(t *testing.T) {
	code, out, errOut := run(t, "rules")
	if code != ExitOK || !strings.Contains(out, "RMP-PKI-010") || !strings.Contains(out, "142 règles") ||
		!strings.Contains(out, "Comptes privilégiés\n") {
		t.Fatalf("code %d : %s / %s", code, out, errOut)
	}
	if !strings.Contains(out, "RMP-ENT-005") {
		t.Errorf("constats d'entreprise absents : %s", out)
	}
	code, out, _ = run(t, "rules", "--format", "json")
	var rs []map[string]any
	if code != ExitOK || json.Unmarshal([]byte(out), &rs) != nil || len(rs) != 142 {
		t.Errorf("json : code %d, %d règles", code, len(rs))
	}
	if code, _, _ := run(t, "rules", "--format", "pdf"); code != ExitUsage {
		t.Errorf("format inconnu : code %d", code)
	}
}

func TestRulesInvalidExternal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("id: RMP-X-001\ntitle: incomplète\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run(t, "rules", "--rules-dir", dir); code == ExitOK || errOut == "" {
		t.Errorf("règle invalide acceptée : code %d", code)
	}
}

func TestRulesDoc(t *testing.T) {
	code, out, errOut := run(t, "rules", "--format", "markdown")
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
	path := filepath.Join("..", "..", "docs", "RULES.md")
	if os.Getenv("RMP_UPDATE_DOCS") != "" {
		if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (RMP_UPDATE_DOCS=1 pour la créer)", err)
	}
	if string(want) != out {
		t.Error("docs/RULES.md n'est pas à jour : RMP_UPDATE_DOCS=1 go test ./internal/cli -run TestRulesDoc")
	}
}
