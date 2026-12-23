// internal/report/forest_test.go
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/net/html"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/schemas"
)

// sampleForest : corp.test (sample, score 0) et emea.corp.test (score 80),
// apac.corp.test non collecté. Les deux domaines ont le même défaut ESC1 sur
// le modèle « Web », emea en a un second sur « VPN ».
func sampleForest(t *testing.T) *ForestReport {
	t.Helper()
	root := sample(t)
	esc1 := func(objs ...string) Finding {
		f := Finding{RuleID: "RMP-PKI-001", Revision: 1, Title: "ESC1", Description: "ESC1", Severity: "critical", Category: "pki", Status: rules.StatusFail, ANSSILevel: 1, Weight: 10, Checked: 3,
			Matches: []rules.Match{}, Tags: []string{}, References: References{ANSSI: []string{}, MITRE: []string{}, CIS: []string{}, Links: []string{}},
			Remediation: Remediation{Summary: "corriger", Effort: 2, References: []string{}}}
		for _, o := range objs {
			f.Matches = append(f.Matches, rules.Match{Object: o, Message: o + " : sujet fourni", Fields: map[string]any{}})
		}
		return f
	}
	root.Findings[1] = esc1("Web")
	emea := sample(t)
	emea.Domain.DNSName, emea.Domain.SID = "emea.corp.test", "S-1-5-21-7-8-9"
	emea.Score.Score, emea.Score.Level, emea.Score.Indicative = 80, 4, false
	emea.Findings = []Finding{esc1("Web", "VPN")}
	emea.Summary.ByStatus = map[string]int{"fail": 1}

	b := &model.ForestBundle{
		Meta: model.ForestMeta{StartedAt: time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC),
			Errors: []model.DomainError{{Domain: "apac.corp.test", Message: "aucun DC joignable"}}},
		Forest: model.Forest{RootDomain: "corp.test", FunctionalLevel: 7, Domains: []model.ForestDomain{
			{DNSName: "corp.test", Root: true, TreeRoot: true},
			{DNSName: "emea.corp.test", Parent: "corp.test"},
			{DNSName: "apac.corp.test", Parent: "corp.test"},
			{DNSName: "old.corp.test", Parent: "corp.test", Disabled: true},
		}},
	}
	return BuildForest(b, []*Report{root, emea}, "v1.7.0-test", time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
}

func TestBuildForest(t *testing.T) {
	fr := sampleForest(t)
	if fr.Kind != KindForest || fr.Score.WeakestDomain != "corp.test" || fr.Score.Score != 0 || fr.Score.Level != 1 {
		t.Errorf("score : %+v", fr.Score)
	}
	if !fr.Score.Indicative || !strings.Contains(fr.Score.IndicativeReason, "non collecté(s) : apac.corp.test") ||
		!strings.Contains(fr.Score.IndicativeReason, "score de corp.test indicatif") || strings.Contains(fr.Score.IndicativeReason, "old.corp.test") {
		t.Errorf("raison : %q", fr.Score.IndicativeReason)
	}
	d := fr.Forest.Domains
	if len(d) != 4 || !d[0].Collected || !d[1].Collected || d[1].Score != 80 || d[1].Failing != 1 ||
		d[2].Collected || d[2].Error != "aucun DC joignable" || !d[3].Disabled {
		t.Errorf("domaines : %+v", d)
	}
	if len(fr.ForestWide) != 1 || len(fr.ForestWide[0].Matches) != 2 {
		t.Fatalf("constats communs : %+v", fr.ForestWide)
	}
	web, vpn := fr.ForestWide[0].Matches[0], fr.ForestWide[0].Matches[1]
	if web.Object != "Web" || strings.Join(web.Domains, ",") != "corp.test,emea.corp.test" ||
		vpn.Object != "VPN" || strings.Join(vpn.Domains, ",") != "emea.corp.test" {
		t.Errorf("regroupement : %+v", fr.ForestWide[0].Matches)
	}
}

func TestForestReportMatchesSchema(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleForest(t).WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	for url, data := range map[string][]byte{schemas.ReportSchemaURL: schemas.ReportSchema, schemas.ForestReportSchemaURL: schemas.ForestReportSchema} {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
	}
	sch, err := c.Compile(schemas.ForestReportSchemaURL)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(doc); err != nil {
		t.Fatalf("rapport de forêt non conforme à son schéma : %v", err)
	}
}

func TestReadAnyReport(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleForest(t).WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	any, err := ReadAnyReport(bytes.NewReader(data))
	if err != nil || any.Forest == nil || any.Domain != nil || len(any.Forest.Domains) != 2 {
		t.Fatalf("forêt : %v %+v", err, any)
	}
	if _, err := ReadReport(bytes.NewReader(data)); err == nil || !strings.Contains(err.Error(), "forêt") {
		t.Errorf("ReadReport d'un rapport de forêt : %v", err)
	}
	buf.Reset()
	if err := sample(t).WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	if any, err := ReadAnyReport(&buf); err != nil || any.Domain == nil || any.Forest != nil {
		t.Errorf("domaine : %v", err)
	}
	for in, want := range map[string]string{
		`{"report_version":1,"kind":"autre"}`:                   "inconnu",
		`{"kind":"forest"}`:                                     "report_version absent",
		`{"report_version":9,"kind":"forest"}`:                  "plus récent",
		`{"report_version":1,"kind":"forest","domains":[null]}`: "vide",
	} {
		if _, err := ReadAnyReport(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}

func TestForestHTML(t *testing.T) {
	var buf bytes.Buffer
	if err := sampleForest(t).WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"Audit Active Directory : forêt corp.test", `href="#d1-top"`, `href="#d2-top"`, "Domaine emea.corp.test",
		"non collecté : aucun DC joignable", "désactivé", "Constats communs à la forêt", "corp.test, emea.corp.test",
		`id="d1-RMP-KRB-001"`, `id="d2-RMP-PKI-001"`, `id="toolbar"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML sans %q", want)
		}
	}
	// Identifiants uniques (ancres des deux domaines, une seule barre de filtres).
	doc, err := html.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			for _, a := range n.Attr {
				if a.Key == "id" {
					ids[a.Val]++
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	for id, n := range ids {
		if n > 1 {
			t.Errorf("identifiant %q répété %d fois", id, n)
		}
	}
}

func TestForestCSVAndSARIF(t *testing.T) {
	fr := sampleForest(t)
	var buf bytes.Buffer
	if err := fr.WriteCSV(&buf, CSVOptions{NoBOM: true}); err != nil {
		t.Fatal(err)
	}
	r := csv.NewReader(&buf)
	r.Comma = ';'
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// En-tête, KRB-001 et ESC1 « Web » de corp.test, ESC1 « Web » et « VPN » d'emea.
	if len(recs) != 5 || recs[0][0] != "domaine" || recs[1][0] != "corp.test" || recs[4][0] != "emea.corp.test" {
		t.Errorf("CSV : %v", recs)
	}

	buf.Reset()
	if err := fr.WriteSARIF(&buf); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			AutomationDetails struct{ ID string } `json:"automationDetails"`
			Properties        map[string]any      `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 2 || log.Runs[1].AutomationDetails.ID != "rempart/emea.corp.test/" || log.Runs[0].Properties["forest"] != "corp.test" {
		t.Errorf("SARIF : %+v", log.Runs)
	}
	// Validation contre le schéma OASIS.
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
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("SARIF invalide : %v", err)
	}
}

func forestOf(root string, reports ...*Report) *ForestReport {
	b := &model.ForestBundle{Forest: model.Forest{RootDomain: root}}
	for _, r := range reports {
		b.Forest.Domains = append(b.Forest.Domains, model.ForestDomain{DNSName: r.Domain.DNSName})
	}
	return BuildForest(b, reports, "v1.7.0-test", time.Now())
}

func TestCompareForest(t *testing.T) {
	emea := func(score float64, level int, fs ...Finding) *Report {
		r := rpt(score, level, fs...)
		r.Domain.DNSName, r.Domain.SID = "emea.corp.test", "S-1-5-21-7-8-9"
		return r
	}
	apac := rpt(90, 5)
	apac.Domain.DNSName, apac.Domain.SID = "apac.corp.test", ""
	oldF := forestOf("corp.test", rpt(70, 3, fnd("RMP-KRB-001", "fail", "a")), emea(60, 3, fnd("RMP-KRB-002", "pass")), apac)
	newF := forestOf("corp.test", rpt(80, 4, fnd("RMP-KRB-001", "pass")), emea(40, 2, fnd("RMP-KRB-002", "fail", "x")))

	d, err := CompareForest(oldF, newF, false)
	if err != nil {
		t.Fatal(err)
	}
	if d.Old.Score != 60 || d.New.Score != 40 || d.LevelDelta != -1 || d.Old.WeakestDomain != "emea.corp.test" ||
		strings.Join(d.RemovedDomains, ",") != "apac.corp.test" || len(d.AddedDomains) != 0 || len(d.Domains) != 2 {
		t.Errorf("comparaison : %+v", d)
	}
	if !d.Regression() {
		t.Error("régression non détectée")
	}
	if nf, no := d.Totals(); nf != 1 || no != 1 {
		t.Errorf("totaux : %d %d", nf, no)
	}
	var buf bytes.Buffer
	if err := d.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Forêt corp.test", "Score de la forêt 60 -> 40", "qui ne sont plus analysés : apac.corp.test", "══════ emea.corp.test ══════", "NOUVEAU DÉFAUT"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("texte sans %q :\n%s", want, buf.String())
		}
	}

	// Sans changement : pas de régression.
	same, err := CompareForest(newF, newF, false)
	if err != nil || same.Regression() {
		t.Errorf("forêt identique : %v %+v", err, same)
	}
	// Autre forêt.
	if _, err := CompareForest(oldF, forestOf("other.test", rpt(1, 1)), false); err == nil {
		t.Error("forêts différentes acceptées")
	}
}
