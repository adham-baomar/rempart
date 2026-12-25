// internal/report/executive_test.go
package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/rules"
)

func TestRiskOf(t *testing.T) {
	for id, want := range map[string]int{
		"RMP-ACL-003": riskDomain, "RMP-PRIV-001": riskDomain, "RMP-TIER-001": riskDomain, "RMP-HYB-001": riskDomain,
		"RMP-PROTO-014": riskDomain, "RMP-KRB-001": riskIdentity, "RMP-PROTO-031": riskIdentity,
		"RMP-PKI-001": riskPKI, "RMP-PKI-020": riskDetection, "RMP-AUDIT-002": riskDetection,
		"RMP-PROTO-044": riskRecovery, "RMP-KRB-013": riskRecovery, "EXT-001": riskDomain,
	} {
		if got := riskOf(id); got != want {
			t.Errorf("%s : %d, attendu %d", id, got, want)
		}
	}
	// Les règles nommées dans les exceptions de classement existent.
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range loaded {
		ids = append(ids, r.ID)
	}
	for id := range riskOverrides {
		if strings.Count(id, "-") == 2 && !slices.Contains(ids, id) {
			t.Errorf("règle inconnue : %s", id)
		}
	}
}

func TestExecutiveSummary(t *testing.T) {
	f := func(id, sev string, effort int) Finding {
		return Finding{RuleID: id, Title: "titre " + id, Severity: sev, Status: "fail", Remediation: Remediation{Effort: effort}}
	}
	r := &Report{Findings: []Finding{
		f("RMP-PKI-019", "low", 2), f("RMP-ACL-003", "critical", 4), f("RMP-KRB-003", "high", 2),
		f("RMP-KRB-005", "high", 3), f("RMP-PROTO-010", "medium", 3),
		{RuleID: "RMP-ACL-005", Severity: "critical", Status: "fail", FullyAccepted: true},
		{RuleID: "RMP-ACL-004", Severity: "critical", Status: "pass"},
	}}
	v := r.ExecutiveSummary()
	ids := func(p ExecutivePhase) []string {
		var out []string
		for _, x := range p.Items {
			out = append(out, x.RuleID)
		}
		return out
	}
	if v.Open != 5 || !slices.Equal(ids(v.Phases[0]), []string{"RMP-ACL-003", "RMP-KRB-003"}) ||
		!slices.Equal(ids(v.Phases[1]), []string{"RMP-KRB-005"}) ||
		!slices.Equal(ids(v.Phases[2]), []string{"RMP-PROTO-010", "RMP-PKI-019"}) {
		t.Errorf("phases : %v %v %v", ids(v.Phases[0]), ids(v.Phases[1]), ids(v.Phases[2]))
	}
	if len(v.Risks) != 3 || v.Risks[0].Title != riskLabels[riskDomain].Title || v.Risks[1].Rules != 3 {
		t.Errorf("risques : %+v", v.Risks)
	}
}
