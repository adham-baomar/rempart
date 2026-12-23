// internal/report/diff_test.go
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/scoring"
)

func fnd(id, status string, objs ...string) Finding {
	f := Finding{RuleID: id, Title: "Titre " + id, Severity: "high", Category: "kerberos", Status: status, Matches: []rules.Match{}}
	for _, o := range objs {
		f.Matches = append(f.Matches, rules.Match{Object: o})
	}
	return f
}

func rpt(score float64, level int, fs ...Finding) *Report {
	return &Report{
		ReportVersion: ReportVersion, Domain: Domain{DNSName: "corp.test", SID: "S-1-5-21-1-2-3"},
		Collection: Collection{StartedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)},
		Score: scoring.Result{Score: score, Level: level, Categories: []scoring.CategoryScore{
			{Category: scoring.Category{ID: "kerberos", Label: "Kerberos"}, Score: score, Level: level},
		}},
		Findings: fs,
	}
}

func TestCompare(t *testing.T) {
	oldR := rpt(60, 3,
		fnd("RMP-A", "pass"),
		fnd("RMP-B", "fail", "x", "y"),
		fnd("RMP-C", "fail", "x"),
		fnd("RMP-D", "fail", "x"),
		fnd("RMP-E", "fail", "x", "y"),
		fnd("RMP-F", "not_evaluated"),
		fnd("RMP-G", "fail", "same"),
		fnd("RMP-OLD", "pass"),
	)
	newR := rpt(41.25, 2,
		fnd("RMP-A", "fail", "a1", "a2"), // nouveau défaut
		fnd("RMP-B", "pass"),             // corrigé
		fnd("RMP-C", "fail", "x", "z"),   // aggravé
		fnd("RMP-D", "fail"),             // en défaut sans objet : ne devrait pas arriver, traité comme amélioré
		fnd("RMP-E", "fail", "y", "w"),   // modifié
		fnd("RMP-F", "fail", "f1"),       // statut : non évaluée -> en défaut
		fnd("RMP-G", "fail", "same"),     // inchangé
		fnd("RMP-NEW", "fail", "n1"),     // règle ajoutée
	)
	newR.Collection.StartedAt = newR.Collection.StartedAt.AddDate(0, 0, 7)

	d, err := Compare(oldR, newR, false)
	if err != nil {
		t.Fatal(err)
	}
	if d.ScoreDelta != -18.8 || d.LevelDelta != -1 || !d.Regression() {
		t.Errorf("delta : %v %v", d.ScoreDelta, d.LevelDelta)
	}
	got := map[string]RuleDelta{}
	var order []string
	for _, r := range d.Rules {
		got[r.RuleID] = r
		order = append(order, r.RuleID)
	}
	want := map[string]string{
		"RMP-A": ChangeNewFailure, "RMP-B": ChangeFixed, "RMP-C": ChangeWorsened, "RMP-D": ChangeImproved,
		"RMP-E": ChangeMixed, "RMP-F": ChangeStatus, "RMP-NEW": ChangeAdded, "RMP-OLD": ChangeRemoved,
	}
	for id, c := range want {
		if got[id].Change != c {
			t.Errorf("%s : %q, attendu %q", id, got[id].Change, c)
		}
	}
	if _, ok := got["RMP-G"]; ok {
		t.Error("une règle inchangée ne doit pas être listée")
	}
	if !slices.Equal(order[:3], []string{"RMP-A", "RMP-C", "RMP-E"}) {
		t.Errorf("ordre : %v", order)
	}
	if !slices.Equal(got["RMP-A"].NewObjects, []string{"a1", "a2"}) || !slices.Equal(got["RMP-B"].FixedObjects, []string{"x", "y"}) ||
		!slices.Equal(got["RMP-C"].NewObjects, []string{"z"}) || !slices.Equal(got["RMP-C"].StillFailing, []string{"x"}) ||
		!slices.Equal(got["RMP-E"].FixedObjects, []string{"x"}) || len(got["RMP-F"].NewObjects) != 0 {
		t.Errorf("objets : %+v", got)
	}
	// a1, a2, z, w apparus (n1 relève d'une règle ajoutée) ; x, y (B), x (D), x (E) corrigés.
	if d.NewObjects != 4 || d.FixedObjects != 4 || !slices.Equal(got["RMP-NEW"].NewObjects, []string{"n1"}) {
		t.Errorf("objets : +%d -%d", d.NewObjects, d.FixedObjects)
	}
	if d.Categories[0].Delta != -18.8 || d.Categories[0].OldLevel != 3 {
		t.Errorf("catégorie : %+v", d.Categories[0])
	}

	var b bytes.Buffer
	if err := d.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Score 60 -> 41 (-18.8), niveau 3 -> 2", "[NOUVEAU DÉFAUT] RMP-A", "+ a1, a2", "[CORRIGÉ] RMP-B", "- x, y",
		"[RÈGLE RETIRÉE] RMP-OLD", "statut : not_evaluated -> fail", "1 défaut(s) apparu(s), 2 aggravé(s), 1 corrigé(s)"} {
		if !strings.Contains(b.String(), w) {
			t.Errorf("texte sans %q :\n%s", w, b.String())
		}
	}
	b.Reset()
	if err := d.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	var back Diff
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.DiffVersion != 2 || len(back.Rules) != len(d.Rules) {
		t.Errorf("JSON : %v", err)
	}
}

func TestCompareNoChangeAndDomain(t *testing.T) {
	a := rpt(100, 5, fnd("RMP-A", "pass"))
	d, err := Compare(a, a, false)
	if err != nil || d.Regression() || len(d.Rules) != 0 || d.ScoreDelta != 0 {
		t.Fatalf("aucun changement attendu : %+v %v", d, err)
	}
	var b bytes.Buffer
	_ = d.WriteText(&b)
	if !strings.Contains(b.String(), "Aucun changement") {
		t.Error(b.String())
	}

	other := rpt(100, 5)
	other.Domain.DNSName = "autre.test"
	if _, err := Compare(a, other, false); !errors.Is(err, ErrDomainMismatch) {
		t.Errorf("domaine différent : %v", err)
	}
	if _, err := Compare(a, other, true); err != nil {
		t.Errorf("--force : %v", err)
	}
	sameName := rpt(100, 5)
	sameName.Domain.SID = "S-1-5-21-9-9-9"
	if _, err := Compare(a, sameName, false); !errors.Is(err, ErrDomainMismatch) {
		t.Error("même nom, SID différent : refus attendu")
	}
}

func TestReadReport(t *testing.T) {
	var b bytes.Buffer
	if err := sample(t).WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	r, err := ReadReport(&b)
	if err != nil || r.Domain.DNSName != "corp.test" || len(r.Findings) != 2 {
		t.Fatalf("relecture : %v", err)
	}
	for in, want := range map[string]string{
		`{"schema_version":1,"meta":{}}`: "n'est pas un rapport",
		`{"report_version":99}`:          "plus récent",
		`{`:                              "illisible",
	} {
		if _, err := ReadReport(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}
