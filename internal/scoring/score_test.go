// internal/scoring/score_test.go
package scoring

import (
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func rule(id, cat, sev string, level, weight, failing int) Input {
	return Input{RuleID: id, Category: cat, Severity: sev, ANSSILevel: level, Weight: weight,
		Saturation: 10, Effort: 2, Evaluated: true, Failing: failing}
}

// docExample reproduit l'exemple chiffré de docs/PHASE1-ARCHITECTURE.md §5.3.
func docExample() []Input {
	return []Input{
		rule("PRIV-A", "privileged_accounts", "critical", 2, 2, 1),
		rule("PRIV-B", "privileged_accounts", "high", 3, 8, 0),
		rule("RMP-KRB-001", "kerberos", "critical", 1, 10, 1),
		rule("KRB-B", "kerberos", "medium", 3, 4, 3),
		rule("KRB-C", "kerberos", "medium", 3, 26, 0),
		rule("RMP-PKI-001", "pki_adcs", "critical", 1, 3, 1),
		rule("PKI-B", "pki_adcs", "high", 2, 7, 0),
		rule("ACL-A", "acl_delegation", "critical", 3, 3, 1),
		rule("ACL-B", "acl_delegation", "high", 3, 17, 0),
		rule("PROTO-A", "protocols_gpo", "critical", 3, 1, 1),
		rule("PROTO-B", "protocols_gpo", "high", 3, 9, 0),
	}
}

func near(a, b, eps float64) bool { return math.Abs(a-b) <= eps }

func TestExposure(t *testing.T) {
	if e := exposure(rule("x", "kerberos", "high", 2, 4, 0)); e != 0 {
		t.Errorf("aucun objet : %v", e)
	}
	if e := exposure(rule("x", "kerberos", "critical", 2, 4, 1)); e != 1 {
		t.Errorf("critique : %v", e)
	}
	if e := exposure(rule("x", "kerberos", "medium", 3, 4, 3)); !near(e, 0.8313, 0.0001) {
		t.Errorf("3 objets, K=10 : %v", e)
	}
	if e := exposure(rule("x", "kerberos", "medium", 3, 4, 500)); e != 1 {
		t.Errorf("saturation : %v", e)
	}
	in := rule("x", "kerberos", "high", 2, 4, 1)
	in.Tier0 = true
	if p := penalty(in); p > 4 || !near(p, 4, 1e-9) && p < 4*0.6 {
		t.Errorf("le facteur Tier 0 est plafonné au poids : %v", p)
	}
}

func TestDocExample(t *testing.T) {
	res := Compute(docExample())
	want := map[string][2]float64{ // R_c, S_c
		"privileged_accounts": {80, 45},
		"kerberos":            {66.7, 16.7},
		"pki_adcs":            {70, 17.5},
		"acl_delegation":      {85, 71.3},
		"protocols_gpo":       {90, 72.5},
	}
	for _, c := range res.Categories {
		w := want[c.ID]
		if !near(c.Raw, w[0], 0.05) || !near(c.Score, w[1], 0.05) {
			t.Errorf("%s : R=%v S=%v, attendu %v", c.ID, c.Raw, c.Score, w)
		}
	}
	if res.Level != 1 || !near(res.Raw, 77.8, 0.05) || !near(res.Score, 19.5, 0.05) || res.Coverage != 1 || res.Indicative {
		t.Errorf("global : %+v", res)
	}
	if res.Blocking == nil || !slices.Equal(res.Blocking.RuleIDs, []string{"RMP-KRB-001", "RMP-PKI-001"}) ||
		!near(res.Score+res.Blocking.Gain, 47.2, 0.1) {
		t.Errorf("paquet bloquant : %+v", res.Blocking)
	}
	if len(res.QuickWins) != 5 {
		t.Fatalf("5 gains rapides attendus : %+v", res.QuickWins)
	}
	for i := 1; i < len(res.QuickWins); i++ {
		if res.QuickWins[i].Gain < 0 {
			t.Errorf("gain négatif : %+v", res.QuickWins[i])
		}
	}
}

func TestCoverageAndEmptyCategories(t *testing.T) {
	in := []Input{
		rule("A", "kerberos", "high", 3, 2, 0),
		{RuleID: "B", Category: "pki_adcs", Severity: "high", ANSSILevel: 1, Weight: 8, Evaluated: false},
	}
	res := Compute(in)
	if res.Coverage != 0.2 || !res.Indicative || !strings.Contains(res.IndicativeReason, "20 %") || res.Level != 5 || res.Score != 100 {
		t.Errorf("couverture : %+v", res)
	}
	for _, c := range res.Categories {
		if c.ID == "pki_adcs" && c.Evaluated {
			t.Error("une catégorie sans règle évaluée est exclue")
		}
	}
	full := Compute([]Input{rule("A", "kerberos", "high", 3, 2, 0)})
	if !full.Indicative || !strings.Contains(full.IndicativeReason, "Comptes privilégiés") || full.Coverage != 1 {
		t.Errorf("catégories manquantes : %+v", full)
	}
	if res.Blocking != nil || len(res.QuickWins) != 0 {
		t.Errorf("rien à corriger : %+v", res)
	}
}

// TestMonotonic : corriger une règle ne fait jamais baisser le score.
func TestMonotonic(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	sevs := []string{"critical", "high", "medium", "low", "info"}
	for iter := 0; iter < 2000; iter++ {
		var in []Input
		for i := 0; i < 2+r.IntN(12); i++ {
			c := Categories[r.IntN(len(Categories))].ID
			x := rule(string(rune('A'+i)), c, sevs[r.IntN(len(sevs))], 1+r.IntN(4), 1+r.IntN(10), r.IntN(3)*r.IntN(20))
			x.Tier0 = r.IntN(3) == 0
			x.Saturation = 1 + r.IntN(20)
			in = append(in, x)
		}
		base := compute(in).Score
		for _, x := range in {
			if x.Failing == 0 {
				continue
			}
			after := compute(fixed(in, map[string]bool{x.RuleID: true})).Score
			if after < base-1e-9 {
				t.Fatalf("corriger %s fait baisser le score : %v → %v\n%+v", x.RuleID, base, after, in)
			}
		}
		if base < 0 || base > 100 {
			t.Fatalf("score hors bornes : %v", base)
		}
	}
}
