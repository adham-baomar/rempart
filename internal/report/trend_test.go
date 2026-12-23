// internal/report/trend_test.go
package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/scoring"
)

func matrix(reqs ...compliance.RequirementResult) *compliance.Matrix {
	return &compliance.Matrix{Requirements: reqs}
}

func req(fw, id, status string) compliance.RequirementResult {
	return compliance.RequirementResult{ID: id, Framework: fw, Control: "C-" + id, Title: "Exigence " + id, Status: status}
}

func TestCompareRequirements(t *testing.T) {
	oldR := rpt(60, 3)
	newR := rpt(60, 3)
	oldR.Compliance = matrix(
		req("cis", "a", compliance.StatusCompliant),      // -> en défaut
		req("cis", "b", compliance.StatusNonCompliant),   // -> conforme
		req("cis", "c", compliance.StatusNonCompliant),   // -> accepté
		req("cis", "d", compliance.StatusAccepted),       // -> en défaut (acceptation perdue)
		req("cis", "e", compliance.StatusNotEvaluated),   // -> conforme (autre statut)
		req("cis", "f", compliance.StatusNonCompliant),   // inchangée
		req("cis", "gone", compliance.StatusCompliant),   // retirée
		req("anssi-ad", "a", compliance.StatusCompliant), // même id, autre référentiel : inchangée
	)
	newR.Compliance = matrix(
		req("cis", "a", compliance.StatusNonCompliant),
		req("cis", "b", compliance.StatusCompliant),
		req("cis", "c", compliance.StatusAccepted),
		req("cis", "d", compliance.StatusNonCompliant),
		req("cis", "e", compliance.StatusCompliant),
		req("cis", "f", compliance.StatusNonCompliant),
		req("cis", "new", compliance.StatusCompliant),
		req("anssi-ad", "a", compliance.StatusCompliant),
	)
	d, err := Compare(oldR, newR, false)
	if err != nil {
		t.Fatal(err)
	}
	if !d.RequirementsCompared {
		t.Fatal("exigences non comparées")
	}
	want := map[string]int{ReqNewFailure: 1, ReqFixed: 1, ReqAccepted: 1, ReqExpired: 1, ReqStatus: 1, ReqAdded: 1, ReqRemoved: 1, ReqUnchanged: 2}
	for k, n := range want {
		if d.RequirementCounts[k] != n {
			t.Errorf("%s : %d, %d attendu(s) (%v)", k, d.RequirementCounts[k], n, d.RequirementCounts)
		}
	}
	if len(d.Requirements) != 7 || d.Requirements[0].Change != ReqNewFailure || d.Requirements[1].Change != ReqExpired {
		t.Errorf("tri : %+v", d.Requirements)
	}
	var buf bytes.Buffer
	if err := d.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"1 passée(s) en défaut, 1 corrigée(s), 1 acceptée(s), 1 acceptation(s) perdue(s)", "[ACCEPTATION PERDUE] cis C-d", "[ACCEPTÉE] cis C-c"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("texte sans %q :\n%s", w, buf.String())
		}
	}
	if m := d.ReqMark("cis", "a"); m.Class != "tr-bad" || m.Label == "" {
		t.Errorf("marque : %+v", m)
	}
	if m := d.ReqMark("cis", "f"); m.Class != "tr-same" {
		t.Errorf("marque inchangée : %+v", m)
	}

	// Ancien rapport sans matrice : exigences non comparées, le reste inchangé.
	oldR.Compliance = nil
	d, err = Compare(oldR, newR, false)
	if err != nil || d.RequirementsCompared || len(d.Requirements) != 0 || d.ReqMark("cis", "a").Label != "" {
		t.Errorf("sans matrice : %v %+v", err, d)
	}
	buf.Reset()
	_ = d.WriteText(&buf)
	if !strings.Contains(buf.String(), "Exigences : non comparées") {
		t.Errorf("texte : %s", buf.String())
	}
}

// Une exception ne doit jamais affaiblir la détection de régression : un défaut
// apparu entièrement accepté reste un nouveau défaut pour diff.
func TestExceptionsDoNotHideRegression(t *testing.T) {
	acc, _ := sampleWithExceptions(t) // RMP-KRB-001 en défaut, svc_sql accepté
	old := rpt(80, 3, fnd("RMP-KRB-001", "pass"))
	old.Domain = acc.Domain
	if !acc.Findings[0].FullyAccepted {
		t.Fatalf("préparation : défaut non accepté : %+v", acc.Findings[0])
	}
	d, err := Compare(old, acc, true)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Regression() || d.Counts[ChangeNewFailure] != 1 || d.NewObjects != 1 {
		t.Errorf("l'exception a masqué la régression : %+v", d)
	}
	if d.ScoreWithExceptionsDelta == nil {
		t.Error("écart du score avec exceptions absent")
	}
	if d.New.Score != acc.Score.Score {
		t.Error("la comparaison doit porter sur le score mesuré")
	}
}

func TestScoreWithExceptionsDelta(t *testing.T) {
	oldR, newR := rpt(48, 2), rpt(48, 2)
	d, _ := Compare(oldR, newR, false)
	if d.ScoreWithExceptionsDelta != nil {
		t.Error("écart avec exceptions sans exceptions")
	}
	// Ancien sans exceptions (score mesuré 48), nouveau avec exceptions 51,5.
	newR.ScoreWithExceptions = &scoring.Result{Score: 51.5, Level: 3}
	d, _ = Compare(oldR, newR, false)
	if d.ScoreWithExceptionsDelta == nil || *d.ScoreWithExceptionsDelta != 3.5 || d.ScoreDelta != 0 {
		t.Errorf("écarts : %+v %v", d.ScoreWithExceptionsDelta, d.ScoreDelta)
	}
	if d.Regression() {
		t.Error("une exception n'est pas une régression")
	}
}

func trendReports(t *testing.T) (*Report, *Report) {
	t.Helper()
	oldR := rpt(60, 3, fnd("RMP-KRB-001", "pass"), fnd("RMP-KRB-002", "fail", "x"), fnd("RMP-KRB-003", "fail", "same"))
	newR := rpt(55, 3, fnd("RMP-KRB-001", "fail", "<b>evil</b>"), fnd("RMP-KRB-002", "pass"), fnd("RMP-KRB-003", "fail", "same"))
	oldR.Collection.StartedAt = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	newR.Collection.StartedAt = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	oldR.Compliance = matrix(req("anssi-ad", "vuln1_x", compliance.StatusCompliant))
	newR.Compliance = matrix(req("anssi-ad", "vuln1_x", compliance.StatusNonCompliant))
	newR.Compliance.Frameworks = []compliance.FrameworkSummary{{ID: "anssi-ad", Title: "ANSSI", Total: 1, ByState: map[string]int{}}}
	newR.Compliance.Requirements[0].Rules = []compliance.RuleResult{{ID: "RMP-KRB-001", Relation: "exact", Status: "fail"}}
	return oldR, newR
}

func TestHTMLTrend(t *testing.T) {
	oldR, newR := trendReports(t)
	plain := renderHTML(t, newR)
	if strings.Contains(plain, "Tendance") || strings.Contains(plain, `class="trend`) {
		t.Error("sans baseline, le rapport ne doit pas changer")
	}
	if _, err := newR.AttachTrend(oldR, false); err != nil {
		t.Fatal(err)
	}
	out := renderHTML(t, newR)
	for _, w := range []string{
		"Tendance depuis l'audit du 2026-12-01", "Score mesuré (sans exceptions)", "60.0", "55.0", "▼ -5.0",
		"Nouveau défaut", "Corrigé", "Règles qui ont changé", "Exigences dont le statut a changé", "Passée en défaut",
		`class="trend tr-bad"`, "Score par catégorie",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("HTML sans %q", w)
		}
	}
	if strings.Contains(out, "<b>evil</b>") {
		t.Error("objet non échappé dans la tendance")
	}
	if !strings.Contains(out, "&lt;b&gt;evil&lt;/b&gt;") {
		t.Error("objet absent de la tendance")
	}
	// La tendance ne doit pas apparaître dans le JSON.
	var b bytes.Buffer
	if err := newR.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["Trend"]; ok || strings.Contains(b.String(), "new_failure") {
		t.Error("tendance dans le JSON")
	}
	// Avec exceptions : ligne dédiée.
	newR.ScoreWithExceptions = &scoring.Result{Score: 58.5, Level: 3}
	newR.Trend = nil
	_, _ = newR.AttachTrend(oldR, false)
	if o := renderHTML(t, newR); !strings.Contains(o, "Score avec exceptions") || !strings.Contains(o, "58.5") {
		t.Error("score avec exceptions absent de la tendance")
	}
	// Autre domaine : refus.
	other := rpt(1, 1)
	other.Domain.DNSName = "autre.test"
	if _, err := newR.AttachTrend(other, false); err == nil {
		t.Error("baseline d'un autre domaine acceptée")
	}
}

func TestForestHTMLTrend(t *testing.T) {
	oldR, newR := trendReports(t)
	oldF, newF := forestOf("corp.test", oldR), forestOf("corp.test", newR)
	var b bytes.Buffer
	if err := newF.WriteHTML(&b); err != nil || strings.Contains(b.String(), "Tendance") {
		t.Fatalf("sans baseline : %v", err)
	}
	if _, err := newF.AttachTrend(oldF, false); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := newF.WriteHTML(&b); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Tendance de la forêt depuis", "Tendance depuis l'audit du", "Nouveau défaut"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("HTML de forêt sans %q", w)
		}
	}
}
