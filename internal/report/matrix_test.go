// internal/report/matrix_test.go
package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/schemas"
)

// sampleWithMatrix : sample() avec sa matrice. RMP-KRB-001 est en défaut et
// RMP-PKI-001 non évaluée ; les autres règles sont absentes du jeu.
func sampleWithMatrix(t *testing.T) *Report {
	t.Helper()
	rep := sample(t)
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*rules.Rule{}
	for _, r := range loaded {
		byID[r.ID] = r
	}
	m, err := compliance.Evaluate([]rules.Finding{
		{Rule: byID["RMP-KRB-001"], RuleID: "RMP-KRB-001", Status: rules.StatusFail, Checked: 10, Matches: []rules.Match{{
			Object: "=svc_sql", Fields: map[string]any{"sAMAccountName": "=svc_sql", "spn": []string{"MSSQLSvc/a"}}, Message: "=svc_sql : 1 SPN",
		}}},
		{Rule: byID["RMP-PKI-001"], RuleID: "RMP-PKI-001", Status: rules.StatusNotEvaluated, Reason: "source(s) non collectée(s) : ldap_adcs"},
		{Rule: byID["RMP-PROTO-021"], RuleID: "RMP-PROTO-021", Status: rules.StatusPass, Checked: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	rep.Compliance = m
	return rep
}

func TestMatrixCSV(t *testing.T) {
	rep := sampleWithMatrix(t)
	var buf bytes.Buffer
	if err := rep.WriteMatrixCSV(&buf, CSVOptions{NoBOM: true}); err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(&buf)
	r.Comma = ';'
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs)-1 != rep.matrixRows() || strings.Join(recs[0], ";") != strings.Join(MatrixCSVHeader, ";") {
		t.Fatalf("lignes %d, attendu %d ; en-tête %v", len(recs)-1, rep.matrixRows(), recs[0])
	}
	col := map[string]int{}
	for i, h := range MatrixCSVHeader {
		col[h] = i
	}
	var sawFail, sawPass, sawNotEval bool
	for _, rec := range recs[1:] {
		switch rec[col["regle"]] {
		case "RMP-KRB-001":
			sawFail = true
			if rec[col["statut_exigence"]] != "En défaut" || rec[col["objet"]] != "'=svc_sql" ||
				!strings.Contains(rec[col["valeur_lue"]], "spn=MSSQLSvc/a") || rec[col["source_collecte"]] == "" {
				t.Errorf("ligne de défaut : %v", rec)
			}
		case "RMP-PROTO-021":
			sawPass = true
			if !strings.Contains(rec[col["message"]], "3 objet(s) examiné(s)") {
				t.Errorf("ligne conforme : %v", rec)
			}
		case "RMP-PKI-001":
			sawNotEval = true
			if rec[col["statut_regle"]] != "non évaluée" || !strings.Contains(rec[col["message"]], "ldap_adcs") {
				t.Errorf("ligne non évaluée : %v", rec)
			}
		}
	}
	if !sawFail || !sawPass || !sawNotEval {
		t.Errorf("lignes manquantes : fail=%v pass=%v not_eval=%v", sawFail, sawPass, sawNotEval)
	}
	buf.Reset()
	if err := rep.WriteMatrixCSV(&buf, CSVOptions{}); err != nil || !strings.HasPrefix(buf.String(), "\uFEFFdomaine;") {
		t.Errorf("BOM : %v", err)
	}
}

func TestMatrixInJSONSchemaAndHTML(t *testing.T) {
	rep := sampleWithMatrix(t)
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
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
		t.Fatalf("matrice non conforme au schéma : %v", err)
	}
	buf.Reset()
	if err := rep.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	h := buf.String()
	for _, want := range []string{"Conformité aux référentiels", "ANSSI, points de contrôle Active Directory", "vuln1_spn_priv", "En défaut"} {
		if !strings.Contains(h, want) {
			t.Errorf("HTML sans %q", want)
		}
	}
	if strings.Contains(h, "<script>") && strings.Contains(h, "=svc_sql<script") {
		t.Error("échappement")
	}
}

func TestNoComplianceNoMatrix(t *testing.T) {
	rep := sample(t)
	rep.Compliance = nil
	var buf bytes.Buffer
	if err := rep.WriteMatrixCSV(&buf, CSVOptions{NoBOM: true}); err != nil || strings.Count(buf.String(), "\n") != 1 {
		t.Errorf("matrice vide : %v %q", err, buf.String())
	}
	if err := rep.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
}
