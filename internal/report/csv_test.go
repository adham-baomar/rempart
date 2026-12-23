// internal/report/csv_test.go
package report

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/rules"
)

func readCSV(t *testing.T, b []byte, delim rune) [][]string {
	t.Helper()
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(b, []byte("\uFEFF"))))
	r.Comma = delim
	rows, err := r.ReadAll()
	if err != nil {
		t.Fatalf("CSV illisible : %v\n%s", err, b)
	}
	return rows
}

func TestCSVContent(t *testing.T) {
	rep := sample(t)
	m := &rep.Findings[0].Matches[0]
	m.Fields["distinguishedName"] = "CN=svc_sql,CN=Users,DC=corp,DC=test"
	m.Message = "svc_sql : 1 SPN,\n  dont « MSSQLSvc/db01 »"
	var b bytes.Buffer
	if err := rep.WriteCSV(&b, CSVOptions{}); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b.Bytes(), []byte("\uFEFF")) {
		t.Error("BOM UTF-8 absent")
	}
	if !strings.Contains(b.String(), "\r\n") {
		t.Error("fins de ligne CRLF attendues")
	}
	rows := readCSV(t, b.Bytes(), ';')
	// En-tête + une ligne : la règle non évaluée (PKI-001) n'en produit pas.
	if len(rows) != 2 {
		t.Fatalf("%d lignes : %q", len(rows), rows)
	}
	if strings.Join(rows[0], ";") != strings.Join(CSVHeader, ";") {
		t.Errorf("en-tête : %q", rows[0])
	}
	col := map[string]string{}
	for i, h := range CSVHeader {
		col[h] = rows[1][i]
	}
	want := map[string]string{
		"domaine": "corp.test", "date_collecte": "2026-12-14T10:00:00Z", "regle": "RMP-KRB-001",
		"severite": "critical", "niveau_anssi": "1", "objet": "svc_sql",
		"dn": "CN=svc_sql,CN=Users,DC=corp,DC=test", "tier0": "oui",
		"message": "svc_sql : 1 SPN, dont « MSSQLSvc/db01 »", "penalite_regle": "10.00",
		"anssi": "vuln1_spn_priv", "empreinte": fingerprint("corp.test", "RMP-KRB-001", "svc_sql"),
	}
	for k, v := range want {
		if col[k] != v {
			t.Errorf("%s = %q, attendu %q", k, col[k], v)
		}
	}
	if col["titre"] == "" || col["correction"] == "" || strings.ContainsAny(col["correction"], "\r\n") {
		t.Errorf("titre ou correction : %q / %q", col["titre"], col["correction"])
	}
}

func TestCSVDelimiterAndBOM(t *testing.T) {
	rep := sample(t)
	for _, d := range []rune{',', '\t'} {
		var b bytes.Buffer
		if err := rep.WriteCSV(&b, CSVOptions{Delimiter: d, NoBOM: true}); err != nil {
			t.Fatal(err)
		}
		if bytes.HasPrefix(b.Bytes(), []byte("\uFEFF")) {
			t.Error("BOM écrit malgré NoBOM")
		}
		if rows := readCSV(t, b.Bytes(), d); len(rows) != 2 || len(rows[1]) != len(CSVHeader) {
			t.Errorf("séparateur %q : %q", d, rows)
		}
	}
	if err := rep.WriteCSV(&bytes.Buffer{}, CSVOptions{Delimiter: '|'}); err == nil {
		t.Error("séparateur | accepté")
	}
	for in, want := range map[string]rune{";": ';', ",": ',', "tab": '\t', "virgule": ','} {
		if got, err := ParseCSVDelimiter(in); err != nil || got != want {
			t.Errorf("ParseCSVDelimiter(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseCSVDelimiter("|"); err == nil {
		t.Error("| accepté")
	}
}

// Un nom d'objet choisi par un attaquant ne doit pas devenir une formule.
func TestCSVFormulaInjection(t *testing.T) {
	rep := sample(t)
	rep.Findings[0].Matches = []rules.Match{
		{Object: `=HYPERLINK("http://x","clic")`, Fields: map[string]any{}, Message: "+cmd|' /C calc'!A0"},
		{Object: "@SUM(1)", Fields: map[string]any{}, Message: "-1"},
		{Object: "PC-01", Fields: map[string]any{}, Message: "normal"},
	}
	var b bytes.Buffer
	if err := rep.WriteCSV(&b, CSVOptions{}); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, b.Bytes(), ';')
	if len(rows) != 4 {
		t.Fatalf("%d lignes", len(rows))
	}
	for _, c := range []struct {
		row, col int
		want     string
	}{
		{1, 8, `'=HYPERLINK("http://x","clic")`}, {1, 11, "'+cmd|' /C calc'!A0"},
		{2, 8, "'@SUM(1)"}, {2, 11, "'-1"}, {3, 8, "PC-01"}, {3, 11, "normal"},
	} {
		if got := rows[c.row][c.col]; got != c.want {
			t.Errorf("ligne %d colonne %s = %q, attendu %q", c.row, CSVHeader[c.col], got, c.want)
		}
	}
	// L'empreinte se calcule sur le nom réel, pas sur la cellule neutralisée.
	if rows[1][17] != fingerprint("corp.test", "RMP-KRB-001", `=HYPERLINK("http://x","clic")`) {
		t.Error("empreinte calculée sur la cellule neutralisée")
	}
}

func TestCSVFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "defauts.csv")
	if err := sample(t).WriteCSVFile(path, CSVOptions{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if rows := readCSV(t, b, ';'); len(rows) != 2 {
		t.Errorf("%d lignes", len(rows))
	}
}
