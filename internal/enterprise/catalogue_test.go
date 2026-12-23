// internal/enterprise/catalogue_test.go
package enterprise

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
)

func requirement(t *testing.T, r *Report, id string) compliance.RequirementResult {
	t.Helper()
	for _, q := range r.Compliance.Requirements {
		if q.ID == id {
			return q
		}
	}
	t.Fatalf("exigence %s absente", id)
	return compliance.RequirementResult{}
}

func crossForest(t *testing.T) forests {
	f := twoForests(t, 0)
	admins := &f.b.Groups[0]
	admins.Members = append(admins.Members, fsp(sidA.WithRID(1200)))
	return f
}

func TestCatalogueException(t *testing.T) {
	f := crossForest(t)
	r := f.build(t)
	got := findings(r, "RMP-ENT-004")
	if len(got) != 1 || !slices.Equal(got[0].Objects, []string{"GG-Support@a.test → b.test"}) {
		t.Fatalf("ENT-004 : %+v", got)
	}
	if s := requirement(t, r, "RMP-ENT-004").Status; s != compliance.StatusNonCompliant {
		t.Fatalf("statut %s", s)
	}

	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	set, err := exceptions.Parse([]byte(`version: 1
exceptions:
  - id: EXC-ENT
    rule: RMP-ENT-004
    objects: ["GG-Support@a.test → b.test"]
    justification: Support partagé pendant la migration.
    approved_by: RSSI
    approved_on: 2026-12-01
    expires: 2027-03-01
`), map[string]bool{"RMP-ENT-004": true}, now)
	if err != nil {
		t.Fatal(err)
	}
	var in []ForestInput
	for _, s := range []*model.Snapshot{f.a, f.b} {
		in = append(in, ForestInput{Root: s.Domain.DNSName, Score: 50, Domains: []DomainInput{{Snap: s, Er: enrich.Build(s, now)}}})
	}
	r, err = BuildWith(in, "t", now, set)
	if err != nil {
		t.Fatal(err)
	}
	got = findings(r, "RMP-ENT-004")
	if len(got) != 1 || got[0].Open() || got[0].Accepted[0].ID != "EXC-ENT" {
		t.Fatalf("exception non appliquée : %+v", got)
	}
	if s := requirement(t, r, "RMP-ENT-004").Status; s != compliance.StatusAccepted {
		t.Fatalf("statut %s", s)
	}
	var b strings.Builder
	r.WriteText(&b)
	if !strings.Contains(b.String(), "(accepté)") || !strings.Contains(b.String(), "objet(s) : GG-Support@a.test → b.test") {
		t.Errorf("texte : %s", b.String())
	}
	b.Reset()
	if err := r.WriteHTML(&b); err != nil || !strings.Contains(b.String(), "EXC-ENT") {
		t.Errorf("html : %v", err)
	}
}

// Sans DACL, l'absence de chemin ne vaut pas conformité.
func TestCatalogueWithoutACL(t *testing.T) {
	f := twoForests(t, 0)
	f.a.Meta.Sources = []string{model.SourceLDAP}
	if s := requirement(t, f.build(t), "RMP-ENT-004").Status; s != compliance.StatusNotEvaluated {
		t.Errorf("statut %s", s)
	}
}
