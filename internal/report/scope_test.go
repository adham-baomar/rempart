// internal/report/scope_test.go

package report

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/rules"
)

func TestHTMLScopeStatement(t *testing.T) {
	rep := sampleWithMatrix(t)
	coverage := rep.Compliance.Coverage()
	if !strings.Contains(coverage, "points de contrôle ANSSI") || !strings.Contains(coverage, "v5.1.0") {
		t.Fatalf("couverture : %q", coverage)
	}
	html := renderHTML(t, rep)
	// Deux fois : dans la synthèse COMEX (imprimée seule) et sous la matrice.
	if n := strings.Count(html, "Portée de cette évaluation."); n != 2 {
		t.Errorf("mention de portée : %d fois", n)
	}
	for _, want := range []string{"ni qualifié, ni certifié, ni approuvé", "prestataire qualifié PASSI", "points de contrôle ANSSI Active Directory"} {
		if !strings.Contains(html, want) {
			t.Errorf("absent : %q", want)
		}
	}
	// Sans matrice, la mention reste, sans compteurs.
	rep.Compliance = nil
	html = renderHTML(t, rep)
	if !strings.Contains(html, "Portée de cette évaluation.") || strings.Contains(html, "La matrice couvre") {
		t.Error("mention sans matrice incorrecte")
	}

	var buf bytes.Buffer
	if err := sampleForest(t).WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "Portée de cette évaluation.") {
		t.Error("mention absente du rapport de forêt")
	}
}

// Les nombres écrits dans le README suivent le catalogue.
func TestREADMEScopeCounts(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	var findings []rules.Finding
	for _, r := range loaded {
		findings = append(findings, rules.Finding{Rule: r, RuleID: r.ID, Status: rules.StatusPass})
	}
	m, err := compliance.Evaluate(findings)
	if err != nil {
		t.Fatal(err)
	}
	coverage := m.Coverage()
	if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(string(readme), "\n> ", "\n")), " "), coverage) {
		t.Errorf("le README doit citer : %q", coverage)
	}
}
