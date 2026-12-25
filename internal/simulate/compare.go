// internal/simulate/compare.go
//
// Résultat d'une simulation : comparaison de l'analyse du snapshot avant et
// après les retraits (score, comptes exposés, chemins, règles).
package simulate

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/report"
)

// State est une analyse du snapshot, figée avant toute modification.
type State struct {
	report  *report.Report
	exposed map[string]string // SID -> nom
	tier0   map[string]string // comptes privilégiés actifs, SID -> nom
	paths   map[string]Path   // SID de la source -> chemin le plus court
}

// Path est un chemin d'un détenteur de droit vers le Tier 0.
type Path struct {
	Source      string   `json:"source"`
	Target      string   `json:"target"`
	Steps       []string `json:"steps"`
	Conditional bool     `json:"conditional,omitempty"`
}

// Capture retient d'une analyse ce que la comparaison utilise.
func Capture(er *enrich.Result, rep *report.Report) State {
	s := State{report: rep, exposed: map[string]string{}, tier0: map[string]string{}, paths: map[string]Path{}}
	for sid, p := range er.Tier0Exposure() {
		s.exposed[sid] = p.Name
	}
	for _, p := range er.Directory.Principals() {
		if p.Privileged && p.Enabled && (p.Kind == enrich.KindUser || p.Kind == enrich.KindComputer) {
			s.tier0[p.SID] = p.Name
		}
	}
	for _, list := range [][]enrich.ControlPath{er.ControlPaths, er.AttackPaths} {
		for _, p := range list {
			if old, ok := s.paths[p.SourceSID]; ok && len(old.Steps) <= len(p.Steps) && (!old.Conditional || p.Conditional) {
				continue
			}
			s.paths[p.SourceSID] = Path{Source: p.Name, Target: p.Target, Steps: p.Steps, Conditional: p.Conditional}
		}
	}
	return s
}

// Outcome est le résultat d'une simulation.
type Outcome struct {
	Domain      string    `json:"domain"`
	CollectedAt time.Time `json:"collected_at"`
	Changes     []Applied `json:"changes"`

	ScoreBefore float64 `json:"score_before"`
	ScoreAfter  float64 `json:"score_after"`
	LevelBefore int     `json:"level_before"`
	LevelAfter  int     `json:"level_after"`

	// Comptes non privilégiés pouvant atteindre le Tier 0.
	ExposedBefore  int      `json:"exposed_before"`
	ExposedAfter   int      `json:"exposed_after"`
	NoLongerExpose []string `json:"no_longer_exposed"`
	NewlyExposed   []string `json:"newly_exposed"`
	// Comptes qui cessent d'être privilégiés.
	NoLongerTier0 []string `json:"no_longer_tier0"`

	PathsBefore int    `json:"paths_before"`
	PathsAfter  int    `json:"paths_after"`
	Closed      []Path `json:"paths_closed"`
	Rerouted    []Path `json:"paths_rerouted"` // la source garde un autre chemin
	Opened      []Path `json:"paths_opened"`

	Rules []report.RuleDelta `json:"rules"`
}

// Compare compare deux états du même snapshot.
func Compare(before, after State, changes []Applied) (*Outcome, error) {
	d, err := report.Compare(before.report, after.report, false)
	if err != nil {
		return nil, err
	}
	o := &Outcome{
		Domain: d.Domain, CollectedAt: before.report.Collection.StartedAt, Changes: changes,
		ScoreBefore: before.report.Score.Score, ScoreAfter: after.report.Score.Score,
		LevelBefore: before.report.Score.Level, LevelAfter: after.report.Score.Level,
		ExposedBefore: len(before.exposed), ExposedAfter: len(after.exposed),
		NoLongerExpose: missing(before.exposed, after.exposed), NewlyExposed: missing(after.exposed, before.exposed),
		NoLongerTier0: missing(before.tier0, after.tier0),
		PathsBefore:   len(before.paths), PathsAfter: len(after.paths),
		Closed: []Path{}, Rerouted: []Path{}, Opened: []Path{}, Rules: d.Rules,
	}
	for sid, p := range before.paths {
		n, ok := after.paths[sid]
		switch {
		case !ok:
			o.Closed = append(o.Closed, p)
		case !slices.Equal(p.Steps, n.Steps):
			o.Rerouted = append(o.Rerouted, n)
		}
	}
	for sid, p := range after.paths {
		if _, ok := before.paths[sid]; !ok {
			o.Opened = append(o.Opened, p)
		}
	}
	for _, l := range [][]Path{o.Closed, o.Rerouted, o.Opened} {
		slices.SortFunc(l, func(a, b Path) int { return strings.Compare(a.Source, b.Source) })
	}
	return o, nil
}

// missing : noms présents dans a et absents de b.
func missing(a, b map[string]string) []string {
	out := []string{}
	for sid, name := range a {
		if _, ok := b[sid]; !ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// WriteJSON écrit le résultat en JSON.
func (o *Outcome) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(o)
}

const listMax = 20

func names(l []string) string {
	if len(l) > listMax {
		return fmt.Sprintf("%s… (+%d)", strings.Join(l[:listMax], ", "), len(l)-listMax)
	}
	return strings.Join(l, ", ")
}

// WriteText écrit le résultat lisible.
func (o *Outcome) WriteText(w io.Writer) error {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	p("Simulation sur %s (collecte du %s). Rien n'est modifié dans l'annuaire.\n\n", o.Domain, o.CollectedAt.Local().Format("02/01/2006 15:04"))
	for _, c := range o.Changes {
		p("Retrait : %s\n", c.Description)
		for _, msg := range c.Warnings {
			p("  avertissement : %s\n", msg)
		}
	}
	p("\nScore %.1f -> %.1f (%+.1f), niveau %d -> %d\n", o.ScoreBefore, o.ScoreAfter, o.ScoreAfter-o.ScoreBefore, o.LevelBefore, o.LevelAfter)
	if o.ScoreAfter == o.ScoreBefore {
		p("  Le score ne bouge pas tant que les règles concernées gardent un objet en défaut.\n")
	}
	p("Comptes pouvant atteindre le Tier 0 : %d -> %d\n", o.ExposedBefore, o.ExposedAfter)
	if len(o.NoLongerExpose) > 0 {
		p("  ne l'atteignent plus : %s\n", names(o.NoLongerExpose))
	}
	if len(o.NewlyExposed) > 0 {
		p("  nouvellement comptés : %s\n", names(o.NewlyExposed))
	}
	if len(o.NoLongerTier0) > 0 {
		p("Comptes qui quittent le Tier 0 : %s\n", names(o.NoLongerTier0))
	}
	p("Chemins (un par détenteur de droit) : %d -> %d\n", o.PathsBefore, o.PathsAfter)
	section := func(label string, l []Path) {
		if len(l) == 0 {
			return
		}
		p("\n%s (%d) :\n", label, len(l))
		for i, path := range l {
			if i == listMax {
				p("  … (+%d, voir --format json)\n", len(l)-listMax)
				break
			}
			mark := ""
			if path.Conditional {
				mark = " [conditionnel]"
			}
			p("  - %s vers %s%s\n", path.Source, path.Target, mark)
			for _, s := range path.Steps {
				p("      %s\n", s)
			}
		}
	}
	section("Chemins fermés", o.Closed)
	section("Chemins déviés (une autre route reste)", o.Rerouted)
	section("Chemins ouverts", o.Opened)

	p("\nRègles qui changent :\n")
	if len(o.Rules) == 0 {
		p("  aucune\n")
	}
	labels := map[string]string{report.ChangeFixed: "CORRIGÉE", report.ChangeImproved: "améliorée",
		report.ChangeNewFailure: "NOUVEAU DÉFAUT", report.ChangeWorsened: "aggravée", report.ChangeMixed: "modifiée",
		report.ChangeStatus: "statut"}
	for _, r := range o.Rules {
		p("  [%s] %s : %s\n", labels[r.Change], r.RuleID, r.Title)
		if len(r.FixedObjects) > 0 {
			p("      sortent du défaut : %s\n", names(r.FixedObjects))
		}
		if len(r.NewObjects) > 0 {
			p("      entrent en défaut : %s\n", names(r.NewObjects))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
