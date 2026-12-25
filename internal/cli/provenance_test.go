// internal/cli/provenance_test.go
//
// Traçabilité de la preuve : empreinte du fichier analysé, empreinte du
// catalogue, règles remplacées ou ajoutées par --rules-dir.
package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/winsec"
	ruleset "github.com/adham-baomar/rempart/rules"
	"github.com/adham-baomar/rempart/schemas"
)

func TestAnalyzeProvenance(t *testing.T) {
	snap := writeSnap(t, t.TempDir(), "s.json", &model.Snapshot{
		Domain: model.Domain{DNSName: "a.test", SID: winsec.MustParseSIDString("S-1-5-21-1-1-1")},
	})
	data, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])

	run := func(extra ...string) (*report.Report, string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "r.json")
		html := filepath.Join(filepath.Dir(out), "r.html")
		var stdout, stderr bytes.Buffer
		args := append([]string{"analyze", snap, "-o", out, "--html", html}, extra...)
		if code := executeApp(context.Background(), &app{stdout: &stdout, stderr: &stderr}, args); code != ExitOK {
			t.Fatalf("code %d : %s", code, stderr.String())
		}
		raw, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		validateSchema(t, schemas.ReportSchemaURL, out)
		var rep report.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatal(err)
		}
		page, err := os.ReadFile(html)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(page), want) {
			t.Error("le rapport HTML ne porte pas l'empreinte du snapshot")
		}
		return &rep, string(page)
	}

	base, page := run()
	p := base.Provenance
	if p == nil || len(p.Inputs) != 1 || p.Inputs[0].SHA256 != want || p.Inputs[0].Encrypted {
		t.Fatalf("provenance : %+v", p)
	}
	if len(p.Warnings()) != 0 || strings.Contains(page, "Catalogue modifié") {
		t.Errorf("catalogue intégré signalé comme modifié : %v", p.Warnings())
	}

	// Une règle intégrée copiée, puis neutralisée.
	var original []byte
	err = fs.WalkDir(ruleset.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, "RMP-PROTO-001.yaml") {
			original, err = fs.ReadFile(ruleset.FS, path)
		}
		return err
	})
	if err != nil || original == nil {
		t.Fatalf("règle RMP-PROTO-001 introuvable : %v", err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "RMP-PROTO-001.yaml")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Copie à l'identique, même avec des fins de ligne Windows : rien à signaler.
	write(bytes.ReplaceAll(original, []byte("\n"), []byte("\r\n")))
	same, _ := run("--rules-dir", dir)
	if w := same.Provenance.Warnings(); len(w) != 0 || same.Provenance.Catalogue.SHA256 != p.Catalogue.SHA256 {
		t.Errorf("copie identique signalée : %v", w)
	}

	write(append(append([]byte{}, original...), []byte("\n# modifiée\n")...))
	changed, page := run("--rules-dir", dir, "--emergency-account", "brk-glass-t0")
	c := changed.Provenance
	if len(c.Catalogue.Replaced) != 1 || c.Catalogue.Replaced[0].ID != "RMP-PROTO-001" || c.Catalogue.SHA256 == p.Catalogue.SHA256 {
		t.Fatalf("remplacement non tracé : %+v", c.Catalogue)
	}
	if !strings.Contains(page, "Catalogue modifié") || !strings.Contains(page, "brk-glass-t0") {
		t.Error("avertissement ou compte de secours absent du HTML")
	}
	if w := report.CompareProvenance(p, c); len(w) != 2 {
		t.Errorf("diff : %v", w)
	}
}

// validateSchema vérifie un rapport écrit contre son schéma.
func validateSchema(t *testing.T, url, path string) {
	t.Helper()
	c := jsonschema.NewCompiler()
	for u, data := range map[string][]byte{schemas.ReportSchemaURL: schemas.ReportSchema, schemas.ForestReportSchemaURL: schemas.ForestReportSchema} {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(u, doc); err != nil {
			t.Fatal(err)
		}
	}
	sch, err := c.Compile(url)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Errorf("%s non conforme au schéma : %v", filepath.Base(path), err)
	}
}
