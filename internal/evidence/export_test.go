package evidence

import (
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

var LabForTest = lab

func GraphCutsForTest(snap *model.Snapshot, er *enrich.Result) []string {
	var out []string
	for _, e := range graphOf(snap.Domain.DNSName, er.AttackGraph()).Edges {
		if e.Cut != "" {
			out = append(out, e.Cut)
		}
	}
	return out
}
