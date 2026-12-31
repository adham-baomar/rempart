// internal/app/simulate.go
//
// Simulation de retraits (membre, droit, lien de GPO) et plan de coupures, pour
// « simulate » et pour l'interface. Le snapshot en mémoire est modifié.
package app

import (
	"fmt"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/simulate"
)

// Simulator rejoue l'analyse d'un snapshot d'une collecte.
type Simulator struct {
	Engine  *rules.Engine
	Options enrich.Options
	// Forest : collecte de forêt d'où vient le snapshot, nil sinon.
	Forest  *model.ForestBundle
	Version string
}

func (s Simulator) analyze(snap *model.Snapshot) Analysis {
	opts := s.Options
	if s.Forest != nil {
		opts.Forest = enrich.NewForestContext(s.Forest)
	}
	return Analyze(snap, s.Engine, opts, nil, false, s.Version)
}

// Apply retire les changements demandés et compare avant et après.
func (s Simulator) Apply(snap *model.Snapshot, changes []simulate.Change) (*simulate.Outcome, error) {
	state := func() simulate.State {
		r := s.analyze(snap)
		return simulate.Capture(r.Enriched, r.Report)
	}
	// L'état initial est figé avant que le snapshot ne soit modifié.
	before := state()
	applied, err := simulate.Apply(snap, changes)
	if err != nil {
		return nil, &InputError{Err: err}
	}
	outcome, err := simulate.Compare(before, state(), applied)
	if err != nil {
		return nil, fmt.Errorf("comparaison : %w", err)
	}
	return outcome, nil
}

// Suggest propose jusqu'à n coupures, après les retraits déjà demandés.
func (s Simulator) Suggest(snap *model.Snapshot, n int, changes []simulate.Change) (*simulate.Plan, error) {
	applied, err := simulate.Apply(snap, changes)
	if err != nil {
		return nil, &InputError{Err: err}
	}
	plan := simulate.Suggest(snap, n, func(snap *model.Snapshot) (*enrich.Result, *report.Report) {
		r := s.analyze(snap)
		return r.Enriched, r.Report
	})
	plan.Changes = applied
	return plan, nil
}
