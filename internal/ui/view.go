// internal/ui/view.go
//
// Données du tableau de bord : un extrait du rapport de chaque domaine
// (catégories, défauts, corrections prioritaires, chemins d'attaque). Rien
// n'est recalculé ici.
package ui

import (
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

func newDomainView(r *report.Report) domainView {
	v := domainView{
		Name: r.Domain.DNSName, DC: r.Collection.DC, Score: r.Score.Score, Level: r.Score.Level,
		Indicative: r.Score.Indicative, Coverage: r.Score.Coverage,
		Counts: r.Summary.ByStatus, Severities: r.Summary.BySeverity,
		Categories: r.Score.Categories, Findings: []findingView{},
		QuickWins: r.Score.QuickWins, Blocking: r.Score.Blocking, Paths: r.AttackPaths,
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
