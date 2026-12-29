// internal/report/history_test.go
package report

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func historyReport(day int, score float64) *Report {
	r := chartReport()
	r.Collection.StartedAt = time.Date(2026, 12, day, 12, 0, 0, 0, time.UTC)
	r.Score.Score = score
	return r
}

func TestEvolution(t *testing.T) {
	r := historyReport(29, 60)
	if r.Evolution() != nil {
		t.Fatal("un seul audit : pas de courbe")
	}
	// Désordre, doublon et copie de la collecte courante.
	r.AddHistory(historyReport(20, 40), historyReport(1, 20), historyReport(20, 40), historyReport(29, 1))
	r.AddHistory(historyReport(1, 99))
	c := r.Evolution()
	if c == nil || len(c.Points) != 3 {
		t.Fatalf("%+v", c)
	}
	got := []string{c.Points[0].Score, c.Points[1].Score, c.Points[2].Score}
	if strings.Join(got, " ") != "20 40 60" {
		t.Errorf("ordre : %v", got)
	}
	if c.Points[0].X != "60.0" || c.Points[2].X != "680.0" || c.Points[2].Y != "88.0" {
		t.Errorf("positions : %+v", c.Points)
	}
}

// Des audits rapprochés ne superposent pas leurs étiquettes ; le dernier
// garde la sienne.
func TestEvolutionLabels(t *testing.T) {
	r := historyReport(29, 60)
	r.AddHistory(historyReport(1, 20), historyReport(2, 30), historyReport(28, 50))
	var labelled []bool
	for _, p := range r.Evolution().Points {
		labelled = append(labelled, p.Label)
	}
	if len(labelled) != 4 || !labelled[0] || labelled[1] || labelled[2] || !labelled[3] {
		t.Errorf("%v", labelled)
	}
}

func TestEvolutionInHTML(t *testing.T) {
	r := historyReport(29, 60)
	r.AddHistory(historyReport(1, 20))
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{"Évolution du score", `class="history"`, `points="60.0,152.0 680.0,88.0"`, "01/12/2026"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q absent", want)
		}
	}
	if strings.Contains(s, "pas de mesure précédente") || !strings.Contains(s, "évolution tracée ci-dessus") {
		t.Error("la synthèse ignore la courbe")
	}
	if strings.Contains(s, "Point creux") {
		t.Error("légende sans score indicatif")
	}
	if strings.Contains(s, "ZgotmplZ") || strings.Contains(s, ` style="`) {
		t.Error("attribut refusé")
	}
}
