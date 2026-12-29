// internal/report/dashboard.go
//
// Cartes d'indicateurs de la vue « Direction » du rapport HTML (v3.4). Tout est
// repris du score, des constats, de la matrice de conformité et de la synthèse
// exécutive : aucun indice nouveau n'est calculé, rien n'est ajouté au JSON.
package report

import "github.com/adham-baomar/rempart/internal/scoring"

// dashboardWins borne les gains rapides affichés.
const dashboardWins = 3

// Dashboard porte les valeurs des cartes.
type Dashboard struct {
	// Exposed : comptes sans privilège pouvant atteindre le Tier 0 ; nil quand
	// l'exposition n'a pas été calculée.
	Exposed *int
	// Severe : règles critiques ou élevées en défaut, hors risques entièrement
	// acceptés ; Open : toutes les règles en défaut, hors les mêmes.
	Severe, Open int
	NotEvaluated int
	Wins         []scoring.QuickWin
}

// Dashboard calcule les cartes d'un domaine.
func (r *Report) Dashboard() Dashboard {
	x := r.ExecutiveSummary()
	d := Dashboard{
		Open:         x.Open,
		Severe:       x.BySeverity["critical"] + x.BySeverity["high"],
		NotEvaluated: r.Summary.ByStatus["not_evaluated"],
		Wins:         r.Score.QuickWins[:min(dashboardWins, len(r.Score.QuickWins))],
	}
	if r.Executive != nil {
		n := r.Executive.Exposed
		d.Exposed = &n
	}
	return d
}
