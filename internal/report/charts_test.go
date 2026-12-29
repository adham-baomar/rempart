// internal/report/charts_test.go
package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/scoring"
)

func chartReport() *Report {
	cat := func(label string, score float64, ok bool) scoring.CategoryScore {
		return scoring.CategoryScore{Category: scoring.Category{Label: label}, Score: score, Evaluated: ok}
	}
	fail := func(sev string, effort int) Finding {
		f := Finding{Status: "fail", Severity: sev}
		f.Remediation.Effort = effort
		return f
	}
	accepted := fail("critical", 1)
	accepted.FullyAccepted = true
	return &Report{
		Score: scoring.Result{Score: 48.2, Level: 2, Categories: []scoring.CategoryScore{
			cat("A", 100, true), cat("B", 0, true), cat("C", 50, true), cat("D", 0, false), cat("<E>", 25, true)}},
		Findings: []Finding{fail("high", 3), fail("high", 3), fail("low", 1), accepted, {Status: "pass", Severity: "high"}},
	}
}

func TestCharts(t *testing.T) {
	c := chartReport().Charts()
	if c.Gauge != "48.2 100" {
		t.Errorf("jauge %q", c.Gauge)
	}
	if c.Radar == nil || len(c.Radar.Axes) != 5 || len(c.Radar.Rings) != 4 || len(strings.Fields(c.Radar.Area)) != 4 {
		t.Fatalf("radar : %+v", c.Radar)
	}
	// Premier axe en haut, à 100 : sur l'anneau extérieur.
	if a := c.Radar.Axes[0]; a.PX != "210.0" || a.PY != "48.0" || a.Value != "100" {
		t.Errorf("axe A : %+v", a)
	}
	// 0 est un score (au centre), « non évaluée » n'en est pas un.
	if a := c.Radar.Axes[1]; a.Value != "0" || a.PX != "210.0" || a.PY != "140.0" {
		t.Errorf("axe B : %+v", a)
	}
	if a := c.Radar.Axes[3]; a.Value != "n/a" || a.PX != "" {
		t.Errorf("axe D : %+v", a)
	}
	m := c.Matrix
	if m == nil || m.Total != 3 || len(m.Rows) != 4 || len(m.Cols) != 4 || len(m.Cells) != 16 {
		t.Fatalf("matrice : %+v", m)
	}
	sum := 0
	for _, cell := range m.Cells {
		sum += cell.N
		if (cell.N == 0) != (cell.Opacity == "0") {
			t.Errorf("opacité : %+v", cell)
		}
	}
	if sum != 3 || m.Cells[6].N != 2 || m.Cells[6].Opacity != "0.55" { // élevée, effort 3
		t.Errorf("cases : %+v", m.Cells)
	}
	empty := (&Report{}).Charts()
	if empty.Radar != nil || empty.Matrix != nil {
		t.Errorf("rapport vide : %+v", empty)
	}
}

// Les graphiques respectent la CSP et échappent les libellés.
func TestChartsInHTML(t *testing.T) {
	var buf bytes.Buffer
	if err := chartReport().WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{`class="gauge"`, `stroke-dasharray="48.2 100"`, `class="radar"`, `class="matrix"`, "&lt;E&gt;"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q absent", want)
		}
	}
	if strings.Contains(s, "ZgotmplZ") || strings.Contains(s, ` style="`) || strings.Contains(s, "<E>") {
		t.Error("attribut refusé par html/template ou par la CSP")
	}
}
