// internal/report/dashboard_test.go
package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/scoring"
)

func TestDashboard(t *testing.T) {
	r := chartReport()
	if d := r.Dashboard(); d.Exposed != nil || d.Open != 3 || d.Severe != 2 || len(d.Wins) != 0 {
		t.Errorf("sans exposition : %+v", d)
	}
	r.Executive = &Executive{}
	for _, id := range []string{"A", "B", "C", "D"} {
		r.Score.QuickWins = append(r.Score.QuickWins, scoring.QuickWin{RuleIDs: []string{id}})
	}
	if d := r.Dashboard(); d.Exposed == nil || *d.Exposed != 0 || len(d.Wins) != 3 {
		t.Errorf("%+v", d)
	}
}

// Deux vues ; sans script, aucune n'est masquée (pas de classe sur body).
func TestDashboardViewsInHTML(t *testing.T) {
	r := chartReport()
	r.Executive = &Executive{Exposed: 7}
	var buf bytes.Buffer
	if err := r.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, want := range []string{`data-view="direction"`, `data-view="technique"`, "Exposition du Tier 0",
		`<div class="big st-fail">7</div>`, `class="tech-only"`, "<body>"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q absent", want)
		}
	}
	if strings.Contains(s, "ZgotmplZ") || strings.Contains(s, ` style="`) {
		t.Error("attribut refusé")
	}
	if strings.Count(s, `class="radar"`) != 1 || strings.Count(s, `class="gauge"`) != 2 {
		t.Error("graphiques en double ou absents")
	}
}
