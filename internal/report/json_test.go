// internal/report/json_test.go
package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/winsec"
	"github.com/adham-baomar/rempart/schemas"
)

func sample(t *testing.T) *Report {
	t.Helper()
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
	snap := &model.Snapshot{
		Domain: model.Domain{DNSName: "corp.test", SID: winsec.MustParseSIDString("S-1-5-21-1-2-3"), DomainFunctionalLevel: 7},
		Meta: model.Meta{ToolVersion: "v0.1.0", StartedAt: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			Duration: 1500 * time.Millisecond, Sources: []string{model.SourceLDAP}},
	}
	rep := Build(snap, findings, "v0.1.0", time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC))
	rep.Tiering = &Tiering{
		Tier0OUs: []TierOU{}, Tier2OUs: []TierOU{}, Tier0Hosts: []string{"CA01$"},
		Tier1OUs: []TierOU{{DN: "OU=T1,OU=ADMIN,DC=corp,DC=test", Source: "auto", OUs: 3, Computers: 1, Users: 1,
			Groups: 2, GPOs: []string{"T1 Servers Policy"}}},
	}
	return rep
}

func TestBuildReport(t *testing.T) {
	rep := sample(t)
	if rep.Summary.ByStatus["fail"] != 1 || rep.Summary.ByStatus["not_evaluated"] != 1 || rep.Summary.BySeverity["critical"] != 1 {
		t.Errorf("résumé : %+v", rep.Summary)
	}
	// KRB-001 critique de niveau 1 en défaut : bande [0, 25], catégorie Kerberos à 0.
	if rep.Score.Level != 1 || rep.Score.Score != 0 || !rep.Score.Indicative || rep.Score.Coverage != 0.5 {
		t.Errorf("score : %+v", rep.Score)
	}
	krb := rep.Findings[0]
	if krb.Penalty != 10 || len(krb.References.ANSSI) != 1 || krb.References.ANSSI[0] != "vuln1_spn_priv" ||
		krb.Remediation.PowerShell == "" || rep.Collection.DurationMS != 1500 {
		t.Errorf("constat : %+v", krb)
	}
	if rep.Score.Blocking == nil || rep.Score.Blocking.RuleIDs[0] != "RMP-KRB-001" {
		t.Errorf("paquet bloquant : %+v", rep.Score.Blocking)
	}
}

func TestReportMatchesSchema(t *testing.T) {
	var buf bytes.Buffer
	if err := sample(t).WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ReportSchema))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource(schemas.ReportSchemaURL, schemaDoc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(schemas.ReportSchemaURL)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(doc); err != nil {
		t.Fatalf("rapport non conforme à son schéma : %v", err)
	}
}

func TestWriteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rapport.json")
	if err := sample(t).WriteFile(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(data, &back); err != nil || back.Domain.DNSName != "corp.test" {
		t.Fatalf("relecture : %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Errorf("droits %v, 0600 attendus", st.Mode().Perm())
		}
	}
	if err := sample(t).WriteFile(filepath.Join(t.TempDir(), "absent", "r.json")); err == nil {
		t.Error("répertoire absent : erreur attendue")
	}
}
