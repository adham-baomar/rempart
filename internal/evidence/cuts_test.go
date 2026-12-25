package evidence_test

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/evidence"
	"github.com/adham-baomar/rempart/internal/simulate"
)

// Chaque option affichée par le graphe est acceptée par « simulate ».
func TestGraphCutsApply(t *testing.T) {
	snap := evidence.LabForTest(t)
	cuts := evidence.GraphCutsForTest(snap, enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{}))
	if len(cuts) == 0 {
		t.Fatal("aucune coupure")
	}
	for _, cut := range cuts {
		option, value, _ := strings.Cut(cut, " ")
		kind := simulate.KindRemoveACE
		if option == "--remove-member" {
			kind = simulate.KindRemoveMember
		}
		change, err := simulate.Parse(kind, strings.ReplaceAll(strings.Trim(value, "'"), "''", "'"))
		if err == nil {
			_, err = simulate.Apply(evidence.LabForTest(t), []simulate.Change{change})
		}
		if err != nil {
			t.Errorf("%s : %v", cut, err)
		}
	}
}
