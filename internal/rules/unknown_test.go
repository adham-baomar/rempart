// internal/rules/unknown_test.go
//
// Une donnée non lue ne doit jamais rendre une règle « conforme ».
package rules

import (
	"regexp"
	"slices"
	"testing"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

// Toute règle qui teste un drapeau « donnée lue » doit déclarer condition.unknown.
func TestUnknownDeclared(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	flags := regexp.MustCompile(`obj\.(registryRead|registryExtended|coercionProbed|recycleBinKnown|tierKnown|hostFound)\b`)
	for _, r := range rs {
		if flags.MatchString(r.Condition.Where) && r.Condition.Unknown == "" {
			t.Errorf("%s dépend d'une donnée qui peut manquer sans déclarer condition.unknown", r.ID)
		}
	}
}

func TestUnreadObjects(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rs, func(r *Rule) bool { return r.ID == "RMP-PKI-020" })
	c, err := Compile(rs[i])
	if err != nil {
		t.Fatal(err)
	}
	snap := &model.Snapshot{}
	snap.Meta.Sources = c.Rule.Target.Requires
	read := func(name string, filter int) enrich.Authority {
		return enrich.Authority{Name: name, RegistryRead: true, RegistryExtended: true, AuditFilter: filter}
	}
	eval := func(a ...enrich.Authority) Finding { return c.Evaluate(snap, &enrich.Result{Authorities: a}) }
	off := enrich.Authority{Name: "CA-ETEINTE"}

	if f := eval(read("CA1", 127), off); f.Status != StatusNotEvaluated || f.Checked != 1 ||
		!slices.Equal(f.Unread, []string{"CA-ETEINTE"}) || f.Reason == "" {
		t.Errorf("autorité non lue : %+v", f)
	}
	if f := eval(read("CA1", 0), off); f.Status != StatusFail || f.Checked != 1 || len(f.Matches) != 1 || f.Reason == "" {
		t.Errorf("défaut et autorité non lue : %+v", f)
	}
	if f := eval(read("CA1", 127)); f.Status != StatusPass || f.Checked != 1 || f.Reason != "" {
		t.Errorf("tout lu : %+v", f)
	}
}
