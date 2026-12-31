// internal/ui/editor_test.go

package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/exceptions"
)

const testRule = `id: RMP-PRIV-900
schema_version: 1
revision: 1
status: experimental
title: Règle locale de test
description: Règle écrite dans l'interface.
category: privileged_accounts
severity: medium
anssi_level: 3
weight: 3
references: {}
target:
  collection: accounts
  requires: [ldap]
condition:
  engine: expr
  where: obj.enabled
evidence:
  fields: [sAMAccountName]
  message: "{{ .sAMAccountName }}"
remediation:
  summary: Vérifier le compte.
  effort: 1
  powershell: "# rien à faire ici"
`

func postJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRegles(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}

	code, body, _ := do(t, c, "GET", base+"/api/rules", "", nil)
	var list ruleList
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Rules) < 100 || list.Applied {
		t.Fatalf("catalogue : %d %d règle(s)", code, len(list.Rules))
	}
	code, body, _ = do(t, c, "GET", base+"/api/rules/source?id=RMP-KRB-002", "", nil)
	var src struct {
		YAML string `json:"yaml"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &src) != nil || !strings.Contains(src.YAML, "id: RMP-KRB-002") {
		t.Fatalf("source : %d %s", code, body)
	}
	code, body, _ = do(t, c, "POST", base+"/api/rules/test", postJSON(t, ruleTest{trial: trial{File: "snap.json"}, YAML: testRule}), post)
	var res ruleResult
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil || res.ID != "RMP-PRIV-900" || res.Status == "" {
		t.Fatalf("essai : %d %s", code, body)
	}
	for name, bad := range map[string]string{
		"vide":        "",
		"schéma":      strings.Replace(testRule, "severity: medium", "severity: grave", 1),
		"expression":  strings.Replace(testRule, "where: obj.enabled", "where: obj.inconnu", 1),
		"identifiant": strings.Replace(testRule, "RMP-PRIV-900", "../../evil", 1),
		"intégrée":    src.YAML,
	} {
		if code, body, _ := do(t, c, "POST", base+"/api/rules/save", postJSON(t, ruleSave{YAML: bad}), post); code != 400 {
			t.Errorf("%s : %d %s", name, code, body)
		}
	}

	save := func(text string, confirm bool) saved {
		t.Helper()
		code, body, _ := do(t, c, "POST", base+"/api/rules/save", postJSON(t, ruleSave{YAML: text, Confirm: confirm}), post)
		var out saved
		if code != 200 || json.Unmarshal([]byte(body), &out) != nil {
			t.Fatalf("enregistrement : %d %s", code, body)
		}
		return out
	}
	file := filepath.Join(s.Dir(), ownRules, "RMP-PRIV-900.yaml")
	if out := save(testRule, false); out.Path != file || out.Applied {
		t.Fatalf("enregistrement : %+v", out)
	}
	// Un fichier existant ou une règle intégrée ne sont remplacés qu'après
	// confirmation.
	if out := save(testRule, false); out.Confirm == "" || out.Path != "" {
		t.Errorf("remplacement sans question : %+v", out)
	}
	variant := strings.Replace(src.YAML, "weight: 9", "weight: 8", 1)
	if out := save(variant, false); out.Confirm == "" {
		t.Errorf("règle intégrée remplacée sans question : %+v", out)
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), ownRules, "RMP-KRB-002.yaml")); err == nil {
		t.Error("fichier écrit avant confirmation")
	}
	if out := save(variant, true); out.Path == "" {
		t.Errorf("confirmation : %+v", out)
	}
	_, body, _ = do(t, c, "GET", base+"/api/rules", "", nil)
	if !strings.Contains(body, `"id":"RMP-PRIV-900"`) || !strings.Contains(body, `"replaces":true`) {
		t.Errorf("catalogue après enregistrement : règles locales absentes")
	}
}

func TestExceptions(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}
	items := []exceptions.Exception{{
		ID: "EXC-1", Rule: "RMP-KRB-002", Objects: []string{"svc_a", "svc_a"},
		Justification: "Migration en cours", ApprovedBy: "RSSI",
		ApprovedOn: time.Now().Format("2006-01-02"), Expires: time.Now().AddDate(0, 6, 0).Format("2006-01-02"),
	}}

	code, body, _ := do(t, c, "POST", base+"/api/exceptions/test", postJSON(t, exceptionsTest{trial: trial{File: "snap.json"}, Exceptions: items}), post)
	var res exceptionsResult
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil || len(res.Items) != 1 {
		t.Fatalf("essai : %d %s", code, body)
	}

	save := func(req exceptionsSave) (int, saved, string) {
		t.Helper()
		code, body, _ := do(t, c, "POST", base+"/api/exceptions/save", postJSON(t, req), post)
		var out saved
		_ = json.Unmarshal([]byte(body), &out)
		return code, out, body
	}
	code, first, body := save(exceptionsSave{File: "exc.yaml", Exceptions: items})
	if code != 200 || first.SHA256 == "" || first.Signed {
		t.Fatalf("enregistrement : %d %s", code, body)
	}
	// Sans l'empreinte du fichier lu, rien n'est écrasé.
	if code, _, body := save(exceptionsSave{File: "exc.yaml", Exceptions: items}); code != 400 {
		t.Errorf("écrasement : %d %s", code, body)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), "exc.yaml.sig"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, body := save(exceptionsSave{File: "exc.yaml", SHA256: first.SHA256, Exceptions: items}); code != 200 || !out.Signed {
		t.Errorf("réenregistrement : %d %s", code, body)
	}
	code, body, _ = do(t, c, "GET", base+"/api/exceptions?file=exc.yaml", "", nil)
	var read exceptionsFile
	if code != 200 || json.Unmarshal([]byte(body), &read) != nil || len(read.Exceptions) != 1 || len(read.Exceptions[0].Objects) != 1 || !read.Signed {
		t.Fatalf("relecture : %d %s", code, body)
	}

	for _, name := range []string{"../exc.yaml", "snap.json", ".cache.yaml", "a/b.yaml", `a\b.yaml`, ""} {
		if code, _, body := save(exceptionsSave{File: name, Exceptions: items}); code != 400 {
			t.Errorf("%q : %d %s", name, code, body)
		}
	}
	unknown := []exceptions.Exception{items[0]}
	unknown[0].Rule = "RMP-KRB-999"
	for name, list := range map[string][]exceptions.Exception{"liste vide": {}, "règle inconnue": unknown} {
		if code, _, body := save(exceptionsSave{File: "autre.yaml", Exceptions: list}); code != 400 {
			t.Errorf("%s : %d %s", name, code, body)
		}
	}
}

// L'analyse signale un catalogue complété, comme « rempart analyze ».
func TestAvertissementCatalogue(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte(testRule), 0o600); err != nil {
		t.Fatal(err)
	}
	s.opts.RulesDir = dir
	code, body, _ := do(t, c, "POST", base+"/api/analyze", `{"file":"snap.json"}`,
		map[string]string{"Origin": base, "Content-Type": "application/json"})
	if code != 200 || !strings.Contains(body, "Catalogue complété") {
		t.Errorf("avertissement absent : %d %.300s", code, body)
	}
}
