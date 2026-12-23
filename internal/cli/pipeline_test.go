// internal/cli/pipeline_test.go
//
// Test d'intégration de la chaîne (v2.0) : collecte simulée → analyse (JSON,
// HTML, SARIF, CSV) → rapport validé par son schéma → diff sans régression →
// analyse avec tendance → rapprochement d'entreprise. Chaque maillon a ses
// tests ; celui-ci vérifie leur enchaînement sur de vrais fichiers.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
	"github.com/adham-baomar/rempart/schemas"
)

func runApp(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, args)
	return code, out.String(), errb.String()
}

func validateReport(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ReportSchema))
	if err := c.AddResource(schemas.ReportSchemaURL, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(schemas.ReportSchemaURL)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("%s non conforme au schéma : %v", filepath.Base(path), err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPipelineCollectAnalyzeDiffMerge(t *testing.T) {
	dir := t.TempDir()
	p := func(n string) string { return filepath.Join(dir, n) }

	// 1. Collecte (session simulée).
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, errOut := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", p("snap.json")); code != ExitOK {
		t.Fatalf("collecte : %d %s", code, errOut)
	}

	// 2. Analyse, tous formats ; le rapport JSON suit son schéma.
	code, _, errOut := runApp(t, "analyze", p("snap.json"), "-o", p("r1.json"), "--html", p("r1.html"), "--sarif", p("r1.sarif"), "--csv", p("r1.csv"), "--matrix-csv", p("r1-matrice.csv"))
	if code != ExitOK {
		t.Fatalf("analyse : %d %s", code, errOut)
	}
	rep := validateReport(t, p("r1.json"))
	if n := len(rep["findings"].([]any)); n != len(mustRuleCount(t)) {
		t.Errorf("%d constats, %d règles", n, len(mustRuleCount(t)))
	}
	for _, f := range []string{"r1.html", "r1.sarif", "r1.csv", "r1-matrice.csv"} {
		if st, err := os.Stat(p(f)); err != nil || st.Size() == 0 {
			t.Errorf("%s non écrit : %v", f, err)
		}
	}

	// 3. Même snapshot, même résultat : le diff ne voit aucune régression.
	if code, _, errOut := runApp(t, "analyze", p("snap.json"), "-o", p("r2.json")); code != ExitOK {
		t.Fatalf("seconde analyse : %d %s", code, errOut)
	}
	if code, out, errOut := runApp(t, "diff", p("r1.json"), p("r2.json"), "--fail-on-regression"); code != ExitOK {
		t.Fatalf("diff : %d %s %s", code, out, errOut)
	}

	// 4. Analyse avec tendance : le HTML la contient.
	if code, _, errOut := runApp(t, "analyze", p("snap.json"), "--baseline", p("r1.json"), "--html", p("r3.html")); code != ExitOK {
		t.Fatalf("analyse avec tendance : %d %s", code, errOut)
	}
	if html, _ := os.ReadFile(p("r3.html")); !strings.Contains(string(html), "Tendance") {
		t.Error("le rapport HTML n'a pas de section Tendance")
	}

	// 5. Rapprochement d'entreprise avec un second domaine.
	other := writeSnap(t, dir, "autre.json", &model.Snapshot{
		Domain: model.Domain{DNSName: "autre.test", SID: winsec.MustParseSIDString("S-1-5-21-9-9-9")},
	})
	if code, out, errOut := runApp(t, "merge", p("snap.json"), other, "-o", p("e.json"), "--html", p("e.html")); code != ExitOK {
		t.Fatalf("merge : %d %s %s", code, out, errOut)
	}
	data, _ := os.ReadFile(p("e.json"))
	var e struct {
		Kind    string `json:"kind"`
		Forests []any  `json:"forests"`
	}
	if err := json.Unmarshal(data, &e); err != nil || e.Kind != "enterprise" || len(e.Forests) != 2 {
		t.Errorf("rapport d'entreprise : %v %+v", err, e)
	}
}

// mustRuleCount renvoie les règles intégrées.
func mustRuleCount(t *testing.T) []string {
	t.Helper()
	code, out, errOut := runApp(t, "rules", "--format", "json")
	if code != ExitOK {
		t.Fatalf("rules : %d %s", code, errOut)
	}
	var rs []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(out), &rs); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, len(rs))
	for i, r := range rs {
		ids[i] = r.ID
	}
	return ids
}
