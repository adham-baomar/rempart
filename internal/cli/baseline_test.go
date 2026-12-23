// internal/cli/baseline_test.go
package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func TestAnalyzeBaseline(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}
	base := filepath.Join(dir, "base.json")
	baseHTML := filepath.Join(dir, "base.html")
	if code, _, e := analyzeCLI(t, snap, "-o", base, "--html", baseHTML); code != ExitOK {
		t.Fatalf("analyse : %s", e)
	}
	if b, _ := os.ReadFile(baseHTML); strings.Contains(string(b), "Tendance") {
		t.Fatal("tendance sans baseline")
	}
	baseRep := readJSONFile(t, base)

	// Exception sur toutes les occurrences d'une règle de la matrice.
	inMatrix := map[string]bool{}
	for _, q := range baseRep["compliance"].(map[string]any)["requirements"].([]any) {
		for _, r := range q.(map[string]any)["rules"].([]any) {
			inMatrix[r.(map[string]any)["id"].(string)] = true
		}
	}
	var ruleID string
	var quoted []string
	for _, f := range baseRep["findings"].([]any) {
		m := f.(map[string]any)
		if m["status"] == "fail" && len(m["matches"].([]any)) > 0 && inMatrix[m["rule_id"].(string)] {
			ruleID = m["rule_id"].(string)
			for _, x := range m["matches"].([]any) {
				quoted = append(quoted, fmt.Sprintf("%q", x.(map[string]any)["object"].(string)))
			}
			break
		}
	}
	if ruleID == "" {
		t.Fatal("aucun défaut dans le domaine simulé")
	}
	today := time.Now().UTC()
	excPath := filepath.Join(dir, "exceptions.yaml")
	doc := fmt.Sprintf("version: 1\nexceptions:\n  - id: EXC-001\n    rule: %s\n    objects: [%s]\n    justification: Test.\n    approved_by: RSSI\n    approved_on: %s\n    expires: %s\n",
		ruleID, strings.Join(quoted, ", "), today.Format("2006-01-02"), today.AddDate(0, 6, 0).Format("2006-01-02"))
	if err := os.WriteFile(excPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Deuxième analyse du même snapshot, avec exceptions, comparée à la baseline.
	accJSON, accHTML := filepath.Join(dir, "acc.json"), filepath.Join(dir, "acc.html")
	code, out, e := analyzeCLI(t, snap, "--exceptions", excPath, "--baseline", base, "-o", accJSON, "--html", accHTML)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, e)
	}
	for _, w := range []string{"Tendance depuis l'audit du", "score mesuré", "avec exceptions +", "acceptée(s)"} {
		if !strings.Contains(out, w) {
			t.Errorf("sortie texte sans %q :\n%s", w, out)
		}
	}
	h, err := os.ReadFile(accHTML)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Tendance depuis l'audit du", "Score avec exceptions", "Exigences dont le statut a changé", "Acceptée", `class="trend tr-same"`} {
		if !strings.Contains(string(h), w) {
			t.Errorf("HTML sans %q", w)
		}
	}
	// Le JSON est identique à celui d'une analyse sans baseline (hors dates).
	plainJSON := filepath.Join(dir, "plain.json")
	if code, _, e := analyzeCLI(t, snap, "--exceptions", excPath, "-o", plainJSON); code != ExitOK {
		t.Fatal(e)
	}
	a, b := readJSONFile(t, accJSON), readJSONFile(t, plainJSON)
	if fmt.Sprint(a["score"]) != fmt.Sprint(b["score"]) || fmt.Sprint(a["findings"]) != fmt.Sprint(b["findings"]) || fmt.Sprint(a["compliance"]) != fmt.Sprint(b["compliance"]) {
		t.Error("--baseline ne doit pas modifier le rapport JSON")
	}

	// diff : l'exception ne crée ni ne masque de régression, et le delta par
	// exigence montre l'acceptation.
	code, dout, derr := diffCLI(t, base, accJSON, "--fail-on-regression")
	if code != ExitOK || !strings.Contains(dout, "[ACCEPTÉE]") || !strings.Contains(dout, "Score avec exceptions") {
		t.Errorf("diff : %d %s\n%s", code, derr, dout)
	}
	// Sens inverse : l'acceptation perdue n'est pas une régression de règle mais s'affiche.
	code, dout, _ = diffCLI(t, accJSON, base, "--fail-on-regression")
	if code != ExitOK || !strings.Contains(dout, "ACCEPTATION PERDUE") {
		t.Errorf("diff inverse : %d\n%s", code, dout)
	}

	// Erreurs d'usage : baseline illisible, snapshot au lieu d'un rapport, autre domaine.
	if code, _, _ := analyzeCLI(t, snap, "--baseline", filepath.Join(dir, "absent.json")); code != ExitUsage {
		t.Errorf("baseline absente : %d", code)
	}
	if code, _, e := analyzeCLI(t, snap, "--baseline", snap); code != ExitError || !strings.Contains(e, "rempart analyze -o") {
		t.Errorf("baseline = snapshot : %d %s", code, e)
	}
	bb, _ := os.ReadFile(base)
	other := filepath.Join(dir, "autre.json")
	if err := os.WriteFile(other, []byte(strings.ReplaceAll(string(bb), `"corp.test"`, `"autre.test"`)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := analyzeCLI(t, snap, "--baseline", other); code != ExitUsage || !strings.Contains(e, "--baseline") {
		t.Errorf("baseline d'un autre domaine : %d %s", code, e)
	}
}

func TestAnalyzeBaselineForest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "foret.json")
	_, sessions := twoDomainForest()
	a, _, errb := forestApp(sessions, map[string]*collectortest.Session{"emeadc1.emea.corp.test": sessions["emea.corp.test"]})
	if code := executeApp(context.Background(), a, []string{"collect", "--domain", "corp.test", "--auth", "kerberos", "--forest",
		"--domain-server", "EMEA.corp.test=emeadc1.emea.corp.test", "-o", path}); code != ExitOK {
		t.Fatalf("collecte : %s", errb.String())
	}
	fbase, dbase := filepath.Join(dir, "foret-base.json"), filepath.Join(dir, "dom-base.json")
	if code, _, e := analyzeCLI(t, path, "-o", fbase); code != ExitOK {
		t.Fatal(e)
	}
	if code, _, e := analyzeCLI(t, path, "--domain", "emea.corp.test", "-o", dbase); code != ExitOK {
		t.Fatal(e)
	}
	html := filepath.Join(dir, "f.html")
	code, out, e := analyzeCLI(t, path, "--baseline", fbase, "--html", html)
	if code != ExitOK || !strings.Contains(out, "Tendance de la forêt depuis l'audit du") {
		t.Fatalf("forêt : %d %s\n%s", code, e, out)
	}
	if b, _ := os.ReadFile(html); !strings.Contains(string(b), "Tendance de la forêt depuis") || strings.Count(string(b), "Tendance depuis l'audit du") != 2 {
		t.Error("tendance de forêt ou de domaine absente du HTML")
	}
	// Un seul domaine contre la baseline de forêt (le domaine de même nom) ou de domaine.
	for _, b := range []string{fbase, dbase} {
		if code, out, e := analyzeCLI(t, path, "--domain", "emea.corp.test", "--baseline", b); code != ExitOK || !strings.Contains(out, "Tendance depuis l'audit du") {
			t.Errorf("domaine contre %s : %d %s", b, code, e)
		}
	}
	// Forêt contre baseline de domaine : refus.
	if code, _, e := analyzeCLI(t, path, "--baseline", dbase); code != ExitUsage || !strings.Contains(e, "rapport de domaine") {
		t.Errorf("forêt contre domaine : %d %s", code, e)
	}
}
