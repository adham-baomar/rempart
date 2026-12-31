// internal/ui/view.go
//
// Données du tableau de bord : un extrait du rapport de chaque domaine
// (catégories, défauts, corrections prioritaires, chemins d'attaque). Rien
// n'est recalculé ici.
package ui

import (
	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/scoring"
)

// maxObjects borne les objets envoyés par règle ; le total reste exact et le
// rapport complet les liste tous.
const maxObjects = 100

type domainView struct {
	Name       string                  `json:"name"`
	DC         string                  `json:"dc"`
	Collected  string                  `json:"collected"`
	Score      float64                 `json:"score"`
	Level      int                     `json:"level"`
	Indicative bool                    `json:"indicative"`
	Coverage   float64                 `json:"coverage"`
	Counts     map[string]int          `json:"counts"`
	Severities map[string]int          `json:"severities"`
	Categories []scoring.CategoryScore `json:"categories"`
	Findings   []findingView           `json:"findings"`
	QuickWins  []scoring.QuickWin      `json:"quick_wins"`
	Blocking   *scoring.QuickWin       `json:"blocking,omitempty"`
	Paths      *report.AttackPaths     `json:"attack_paths,omitempty"`
	Direction  directionView           `json:"direction"`
}

// directionView reprend la vue « Direction » du rapport HTML : mêmes calculs,
// sans identifiants de règle ni PowerShell.
type directionView struct {
	Exposed      *int                          `json:"exposed"` // nil : non calculée
	Severe       int                           `json:"severe"`
	Open         int                           `json:"open"`
	NotEvaluated int                           `json:"not_evaluated"`
	Frameworks   []compliance.FrameworkSummary `json:"frameworks"`
	Risks        []riskView                    `json:"risks"`
	Phases       []phaseView                   `json:"phases"`
	Cuts         []cutView                     `json:"cuts"`
	PathsLeft    int                           `json:"paths_left"`
}

type riskView struct {
	Title    string   `json:"title"`
	Impact   string   `json:"impact"`
	Severity string   `json:"severity"`
	Rules    int      `json:"rules"`
	Examples []string `json:"examples"`
}

type phaseView struct {
	Label string       `json:"label"`
	Items []actionView `json:"items"`
	More  int          `json:"more"`
}

type actionView struct {
	Title   string `json:"title"`
	Objects int    `json:"objects"`
	Effort  int    `json:"effort"`
}

type cutView struct {
	Action  string  `json:"action"`
	Exposed int     `json:"exposed"`
	Score   float64 `json:"score"`
}

// newDirectionView : exec est la synthèse des coupures du domaine, nil si elle
// n'a pas été calculée.
func newDirectionView(r *report.Report, exec *report.Executive) directionView {
	x, d := r.ExecutiveSummary(), r.Dashboard()
	v := directionView{
		Severe: d.Severe, Open: d.Open, NotEvaluated: d.NotEvaluated,
		Frameworks: []compliance.FrameworkSummary{}, Risks: []riskView{}, Phases: []phaseView{}, Cuts: []cutView{},
	}
	if r.Compliance != nil {
		v.Frameworks = r.Compliance.Frameworks
	}
	for _, k := range x.Risks {
		v.Risks = append(v.Risks, riskView{Title: k.Title, Impact: k.Impact, Severity: k.Severity, Rules: k.Rules, Examples: k.Examples})
	}
	for _, p := range x.Phases {
		phase := phaseView{Label: p.Label, Items: []actionView{}, More: p.More}
		for _, f := range p.Items {
			phase.Items = append(phase.Items, actionView{Title: f.Title, Objects: len(f.Matches), Effort: f.Remediation.Effort})
		}
		v.Phases = append(v.Phases, phase)
	}
	if exec != nil {
		n := exec.Exposed
		v.Exposed, v.PathsLeft = &n, exec.PathsLeft
		for _, c := range exec.Cuts {
			v.Cuts = append(v.Cuts, cutView{Action: c.Action, Exposed: c.Exposed, Score: c.Score})
		}
	}
	return v
}

type findingView struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Category    string        `json:"category"`
	Severity    string        `json:"severity"`
	Level       int           `json:"anssi_level"`
	Penalty     float64       `json:"penalty"`
	Fix         string        `json:"fix"`
	PowerShell  string        `json:"powershell"`
	Effort      int           `json:"effort"`
	Accepted    bool          `json:"accepted,omitempty"`
	Total       int           `json:"total"`
	Objects     []rules.Match `json:"objects"`
}

func newDomainView(r *report.Report, exec *report.Executive) domainView {
	v := domainView{
		Name: r.Domain.DNSName, DC: r.Collection.DC, Score: r.Score.Score, Level: r.Score.Level,
		Indicative: r.Score.Indicative, Coverage: r.Score.Coverage,
		Counts: r.Summary.ByStatus, Severities: r.Summary.BySeverity,
		Categories: r.Score.Categories, Findings: []findingView{},
		QuickWins: r.Score.QuickWins, Blocking: r.Score.Blocking, Paths: r.AttackPaths,
		Direction: newDirectionView(r, exec),
	}
	if !r.Collection.StartedAt.IsZero() {
		v.Collected = r.Collection.StartedAt.Format("2006-01-02T15:04:05Z07:00")
	}
	for _, f := range r.Findings {
		if f.Status != rules.StatusFail {
			continue
		}
		objects := f.Matches
		if len(objects) > maxObjects {
			objects = objects[:maxObjects]
		}
		v.Findings = append(v.Findings, findingView{
			ID: f.RuleID, Title: f.Title, Description: f.Description, Category: f.Category,
			Severity: f.Severity, Level: f.ANSSILevel, Penalty: f.Penalty,
			Fix: f.Remediation.Summary, PowerShell: f.Remediation.PowerShell, Effort: f.Remediation.Effort,
			Accepted: f.FullyAccepted, Total: len(f.Matches), Objects: objects,
		})
	}
	return v
}
