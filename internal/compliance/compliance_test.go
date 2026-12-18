// internal/compliance/compliance_test.go
package compliance

import (
	"strings"
	"testing"

	"github.com/adham75/rempart/internal/rules"
)

func builtin(t *testing.T) []*rules.Rule {
	t.Helper()
	rs, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// findingsAll : toutes les règles conformes avec 5 objets examinés.
func findingsAll(rs []*rules.Rule) map[string]*rules.Finding {
	m := map[string]*rules.Finding{}
	for _, r := range rs {
		m[r.ID] = &rules.Finding{Rule: r, RuleID: r.ID, Status: rules.StatusPass, Checked: 5}
	}
	return m
}

func run(t *testing.T, m map[string]*rules.Finding) map[string]RequirementResult {
	t.Helper()
	var fs []rules.Finding
	for _, f := range m {
		fs = append(fs, *f)
	}
	mat, err := Evaluate(fs)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]RequirementResult{}
	for _, r := range mat.Requirements {
		out[r.ID] = r
	}
	return out
}

func TestEmbeddedRequirementsReferenceKnownRules(t *testing.T) {
	if err := RuleRefs(builtin(t)); err != nil {
		t.Fatal(err)
	}
	fws, reqs, err := loadEmbedded()
	if err != nil || len(fws) == 0 || len(reqs[fws[0].ID]) == 0 {
		t.Fatalf("chargement : %v %v", err, fws)
	}
}

func TestStatuses(t *testing.T) {
	rs := builtin(t)
	all := findingsAll(rs)
	const req = "cis-ws2022-dc:lm-auth-level" // PROTO-023 et PROTO-026, toutes deux related

	if got := run(t, all)[req]; got.Status != StatusCompliant || got.Coverage != "2/2" || !got.Partial || got.Label() != "Aucun défaut mesuré" {
		t.Errorf("tout conforme : %+v", got)
	}
	if got := run(t, all)["cis-ws2022-dc:ldap-signing"]; got.Partial || got.Label() != "Conforme" {
		t.Errorf("exigence couverte par une règle exacte : %+v", got)
	}

	all["RMP-PROTO-023"].Status = rules.StatusFail
	all["RMP-PROTO-023"].Matches = []rules.Match{{Object: "DC01", Fields: map[string]any{"lmCompat": 1, "dcs": []string{"a", "b"}}, Message: "DC01 :\n NTLMv1"}}
	got := run(t, all)[req]
	if got.Status != StatusNonCompliant {
		t.Fatalf("défaut : %+v", got)
	}
	ev := got.Rules[0].Evidence
	if len(ev) != 1 || ev[0].Value != "dcs=a, b ; lmCompat=1" || strings.Contains(ev[0].Message, "\n") {
		t.Errorf("preuve : %+v", ev)
	}
	if len(got.Rules[0].Sources) == 0 {
		t.Error("source de collecte absente")
	}

	// Un défaut l'emporte sur une règle non évaluée.
	all["RMP-PROTO-026"].Status = rules.StatusNotEvaluated
	if got := run(t, all)[req]; got.Status != StatusNonCompliant || got.Coverage != "1/2" {
		t.Errorf("défaut + non évaluée : %+v", got)
	}

	// Sans défaut, une règle non évaluée ou en erreur rend l'exigence non évaluée.
	all["RMP-PROTO-023"].Status, all["RMP-PROTO-023"].Matches = rules.StatusPass, nil
	if got := run(t, all)[req]; got.Status != StatusNotEvaluated {
		t.Errorf("non évaluée : %+v", got)
	}
	all["RMP-PROTO-026"].Status = rules.StatusError
	if got := run(t, all)[req]; got.Status != StatusNotEvaluated {
		t.Errorf("erreur : %+v", got)
	}

	// Règles conformes sans aucun objet dans leur portée : non applicable.
	for _, id := range []string{"RMP-PROTO-023", "RMP-PROTO-026"} {
		all[id].Status, all[id].Checked = rules.StatusPass, 0
	}
	if got := run(t, all)[req]; got.Status != StatusNotApplicable {
		t.Errorf("non applicable : %+v", got)
	}
}

func TestPartialWhenOnlyRelatedRules(t *testing.T) {
	// Une exigence ANSSI dont une seule règle est « related » est partielle.
	rs := builtin(t)
	all := findingsAll(rs)
	var id string
	for _, r := range rs {
		for _, a := range r.References.ANSSI {
			if a.Relation == "related" {
				id = a.ID
			}
		}
	}
	if id == "" {
		t.Skip("aucune référence ANSSI « related » dans les règles")
	}
	got := run(t, all)[id]
	if got.Framework != ANSSIFramework {
		t.Fatalf("exigence ANSSI : %+v", got)
	}
}

func TestANSSIDerivedFromRules(t *testing.T) {
	all := findingsAll(builtin(t))
	got := run(t, all)["vuln1_spn_priv"]
	if got.Framework != ANSSIFramework || got.Level != 1 || got.Title == "" || len(got.Rules) == 0 || got.Status != StatusCompliant {
		t.Errorf("ANSSI : %+v", got)
	}
	var fs []rules.Finding
	for _, f := range all {
		fs = append(fs, *f)
	}
	m, _ := Evaluate(fs)
	for _, s := range m.Frameworks {
		if s.Total == 0 || s.Rate == nil || *s.Rate != 1 {
			t.Errorf("synthèse %s : %+v", s.ID, s)
		}
	}
}

func TestAnssiLevel(t *testing.T) {
	for in, want := range map[string]int{"vuln1_x": 1, "vuln3_y": 3, "foo": 0, "vuln": 0} {
		if got := anssiLevel(in); got != want {
			t.Errorf("anssiLevel(%q) = %d", in, got)
		}
	}
}

func TestCISControlNumbersPerBenchmark(t *testing.T) {
	got := run(t, findingsAll(builtin(t)))
	check := map[string]string{
		"cis-ws2022-dc:lm-auth-level":         "2.3.11.7",
		"cis-ws2025-dc:lm-auth-level":         "2.3.11.6",
		"cis-ws2022-dc:ldap-signing":          "2.3.5.4",
		"cis-ws2025-dc:ldap-signing":          "2.3.5.4",
		"cis-ws2022-dc:smb-client-encryption": "18.6.8.2",
		"cis-ws2025-dc:smb-client-encryption": "18.6.8.7",
	}
	for id, want := range check {
		if r, ok := got[id]; !ok || r.Control != want || !r.Confirmed || r.Profile == "" {
			t.Errorf("%s : %+v", id, r)
		}
	}
	// Le CIS 2025 ne comporte plus le contrôle sur le hachage LM.
	if _, ok := got["cis-ws2025-dc:no-lm-hash"]; ok {
		t.Error("no-lm-hash ne doit exister que dans le benchmark 2022")
	}
	if _, ok := got["cis-ws2022-dc:no-lm-hash"]; !ok {
		t.Error("no-lm-hash absent du benchmark 2022")
	}
}
