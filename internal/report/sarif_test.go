// internal/report/sarif_test.go
package report

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// testdata/sarif-schema-2.1.0.json : schéma officiel OASIS (dépôt oasis-tcs/sarif-spec).
func TestSARIFValidAgainstSchema(t *testing.T) {
	var b bytes.Buffer
	if err := sample(t).WriteSARIF(&b); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("sarif.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("sarif.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("SARIF invalide : %v", err)
	}
}

func TestSARIFContent(t *testing.T) {
	rep := sample(t)
	rep.Findings[0].Matches[0].Fields["distinguishedName"] = "CN=svc_sql,CN=Users,DC=corp,DC=test"
	var b bytes.Buffer
	if err := rep.WriteSARIF(&b); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Name       string         `json:"name"`
						Properties map[string]any `json:"properties"`
						Help       struct{ Markdown string }
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				RuleIndex           int               `json:"ruleIndex"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					LogicalLocations []struct{ Name, FullyQualifiedName, Kind string } `json:"logicalLocations"`
				} `json:"locations"`
			} `json:"results"`
			Invocations []struct {
				ExecutionSuccessful        bool `json:"executionSuccessful"`
				ToolExecutionNotifications []struct {
					Level   string
					Message struct{ Text string }
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Tool.Driver.Rules) != 2 || run.Tool.Driver.Rules[0].Name != "RmpKrb001" ||
		run.Tool.Driver.Rules[0].Properties["security-severity"] != "9.5" || !strings.Contains(run.Tool.Driver.Rules[0].Help.Markdown, "```powershell") {
		t.Errorf("règles : %+v", run.Tool.Driver.Rules)
	}
	if len(run.Results) != 1 {
		t.Fatalf("%d résultats, 1 attendu", len(run.Results))
	}
	r := run.Results[0]
	loc := r.Locations[0].LogicalLocations[0]
	if r.RuleID != "RMP-KRB-001" || r.RuleIndex != 0 || r.Level != "error" || len(r.PartialFingerprints["rempart/v1"]) != 32 ||
		loc.Name != "svc_sql" || loc.FullyQualifiedName != "CN=svc_sql,CN=Users,DC=corp,DC=test" || loc.Kind != "object" {
		t.Errorf("résultat : %+v", r)
	}
	inv := run.Invocations[0]
	if !inv.ExecutionSuccessful || len(inv.ToolExecutionNotifications) != 1 ||
		!strings.Contains(inv.ToolExecutionNotifications[0].Message.Text, "RMP-PKI-001 Non évaluée") {
		t.Errorf("invocation : %+v", inv)
	}
	// L'empreinte est stable et ne dépend pas de la casse.
	if fingerprint("CORP.test", "RMP-KRB-001", "SVC_SQL") != r.PartialFingerprints["rempart/v1"] {
		t.Error("empreinte instable")
	}
}
