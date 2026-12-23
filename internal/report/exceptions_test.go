// internal/report/exceptions_test.go
package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/winsec"
	"github.com/adham-baomar/rempart/schemas"
)

// sampleWithExceptions accepte svc_sql (RMP-KRB-001) sur le jeu de sample().
func sampleWithExceptions(t *testing.T) (*Report, *Report) {
	t.Helper()
	plain := sample(t)
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*rules.Rule{}
	for _, r := range loaded {
		byID[r.ID] = r
	}
	findings := []rules.Finding{
		{Rule: byID["RMP-KRB-001"], RuleID: "RMP-KRB-001", Status: rules.StatusFail, Checked: 10, Matches: []rules.Match{{
			Object: "svc_sql", Tier0: true, Fields: map[string]any{"sAMAccountName": "svc_sql"}, Message: "svc_sql : 1 SPN",
		}}},
		{Rule: byID["RMP-PKI-001"], RuleID: "RMP-PKI-001", Status: rules.StatusNotEvaluated, Reason: "source(s) non collectée(s) : ldap_adcs"},
	}
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	set, err := exceptions.Parse([]byte(`version: 1
exceptions:
  - id: EXC-7
    rule: RMP-KRB-001
    objects: [SVC_SQL]
    justification: Compte applicatif, migration gMSA prévue.
    approved_by: RSSI
    approved_on: 2026-12-01
    expires: 2027-03-01
`), map[string]bool{"RMP-KRB-001": true}, now)
	if err != nil {
		t.Fatal(err)
	}
	acc := set.Apply("corp.test", findings, now, false)
	snap := &model.Snapshot{Domain: model.Domain{DNSName: "corp.test", SID: winsec.MustParseSIDString("S-1-5-21-1-2-3"), DomainFunctionalLevel: 7},
		Meta: model.Meta{StartedAt: plain.Collection.StartedAt, Sources: []string{model.SourceLDAP}}}
	return BuildWith(snap, findings, "v2.0.0-alpha.4", now, acc, "exceptions.yaml"), plain
}

func TestBuildWithExceptions(t *testing.T) {
	rep, plain := sampleWithExceptions(t)
	if rep.Score.Score != plain.Score.Score || rep.Score.Level != plain.Score.Level {
		t.Errorf("le score mesuré doit ignorer les exceptions : %+v / %+v", rep.Score, plain.Score)
	}
	w := rep.ScoreWithExceptions
	if w == nil || w.Score <= rep.Score.Score || w.Level <= rep.Score.Level {
		t.Fatalf("score avec exceptions : %+v (mesuré %+v)", w, rep.Score)
	}
	f := rep.Findings[0]
	if f.Status != rules.StatusFail || len(f.Matches) != 1 || !f.FullyAccepted || f.AcceptanceOf("svc_sql") == nil || f.OpenMatches() != 0 {
		t.Errorf("le défaut accepté doit rester visible : %+v", f)
	}
	if rep.Summary.ByStatus["fail"] != 1 {
		t.Errorf("résumé : %+v", rep.Summary)
	}
	if e := rep.Exceptions; e == nil || e.Active != 1 || e.AcceptedCount != 1 || e.Source != "exceptions.yaml" {
		t.Errorf("section : %+v", rep.Exceptions)
	}
	if plain.Exceptions != nil || plain.ScoreWithExceptions != nil {
		t.Error("sans fichier d'exceptions, aucune section")
	}
}

func TestExceptionsDoNotMaskRegression(t *testing.T) {
	rep, _ := sampleWithExceptions(t)
	// Ancien rapport : KRB-001 conforme. Le défaut qui apparaît est accepté par
	// une exception, mais diff le compte quand même comme régression.
	old := sample(t)
	for i := range old.Findings {
		if old.Findings[i].RuleID == "RMP-KRB-001" {
			old.Findings[i].Status, old.Findings[i].Matches = "pass", []rules.Match{}
		}
	}
	old.Score.Level = 5
	d, err := Compare(old, rep, false)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Regression() || d.NewObjects != 1 {
		t.Errorf("régression masquée : %+v", d.Counts)
	}
}

func TestExceptionsReportMatchesSchema(t *testing.T) {
	rep, _ := sampleWithExceptions(t)
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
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
	inst, err := jsonschema.UnmarshalJSON(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("rapport non conforme à son schéma : %v", err)
	}
}

func TestExceptionsInHTMLAndSARIF(t *testing.T) {
	rep, _ := sampleWithExceptions(t)
	var h, s bytes.Buffer
	if err := rep.WriteHTML(&h); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Exceptions (acceptations de risque)", "EXC-7", "Avec exceptions", "Compte applicatif"} {
		if !strings.Contains(h.String(), want) {
			t.Errorf("HTML sans %q", want)
		}
	}
	if err := rep.WriteSARIF(&s); err != nil || !strings.Contains(s.String(), `"suppressions"`) {
		t.Errorf("SARIF sans suppression : %v", err)
	}
}
