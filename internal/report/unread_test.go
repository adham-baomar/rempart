// internal/report/unread_test.go
package report

import (
	"slices"
	"testing"

	"github.com/adham-baomar/rempart/internal/rules"
)

func TestCompareUnread(t *testing.T) {
	old := Finding{RuleID: "R", Status: "fail", Matches: []rules.Match{{Object: "CA1"}, {Object: "CA2"}}}
	now := Finding{RuleID: "R", Status: "fail", Matches: []rules.Match{{Object: "CA1"}}, Unread: []string{"CA2"}}
	if d := compareRule(old, now, true); d.Change != ChangeUnchanged || len(d.FixedObjects) != 0 {
		t.Errorf("objet non lu compté comme corrigé : %+v", d)
	}
	if d := compareRule(now, old, true); d.Change != ChangeUnchanged || len(d.NewObjects) != 0 {
		t.Errorf("objet non lu avant compté comme nouveau : %+v", d)
	}
	gone := Finding{RuleID: "R", Status: "not_evaluated", Unread: []string{"CA2"}}
	if d := compareRule(old, gone, true); d.Change != ChangeStatus || slices.Contains(d.FixedObjects, "CA1") {
		t.Errorf("non évaluée : %+v", d)
	}
}
