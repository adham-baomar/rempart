// internal/report/history.go
//
// Courbe d'évolution du score (v3.4) : un point par audit, repris de rapports
// JSON précédents. Rien n'est ajouté au JSON ; SVG sans script ni style en ligne.
package report

import (
	"fmt"
	"sort"
	"time"
)

// Géométrie du graphique, en unités du viewBox.
const (
	histLeft, histRight = 40, 700
	histTop, histBottom = 24, 184
	histLabelGap        = 80 // écart minimal entre deux dates affichées
)

// HistoryPoint est un audit de la courbe.
type HistoryPoint struct {
	When       string
	Score      string
	Level      int
	Failing    int
	Indicative bool
	X, Y, VY   string
	// Label : date sous l'axe et valeur au-dessus du point, quand la place le permet.
	Label bool
}

// HistoryChart est la courbe prête à dessiner.
type HistoryChart struct {
	Line   string
	Grid   []MatrixLabel
	Points []HistoryPoint
	Hollow bool // au moins un score indicatif : légende du point creux
}

// SameDomain indique si deux rapports portent sur le même domaine (nom DNS, et
// SID quand il est connu des deux côtés).
func SameDomain(a, b *Report) bool { return sameDomain(a.Domain, b.Domain) }

// AddHistory ajoute à la courbe des audits précédents du même domaine. Deux
// rapports d'une même collecte (même instant) ne comptent qu'une fois, et le
// rapport courant l'emporte.
func (r *Report) AddHistory(old ...*Report) {
	seen := map[int64]bool{r.Collection.StartedAt.Unix(): true}
	for _, o := range r.History {
		seen[o.CollectedAt.Unix()] = true
	}
	for _, o := range old {
		if k := o.Collection.StartedAt.Unix(); !seen[k] {
			seen[k] = true
			r.History = append(r.History, ref(o))
		}
	}
}

// Evolution calcule la courbe ; nil sans au moins deux audits.
func (r *Report) Evolution() *HistoryChart {
	if len(r.History) == 0 {
		return nil
	}
	all := append([]ReportRef{ref(r)}, r.History...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].CollectedAt.Before(all[j].CollectedAt) })

	first, last := all[0].CollectedAt, all[len(all)-1].CollectedAt
	span := last.Sub(first).Seconds()
	layout := "02/01/2006"
	if last.Sub(first) < 48*time.Hour {
		layout = "02/01 15:04"
	}
	y := func(score float64) float64 { return histBottom - score/100*(histBottom-histTop) }

	c := &HistoryChart{}
	for _, v := range []int{0, 25, 50, 75, 100} {
		c.Grid = append(c.Grid, MatrixLabel{Text: fmt.Sprint(v), X: histLeft - 6, Y: int(y(float64(v)))})
	}
	xs := make([]float64, len(all))
	for i, a := range all {
		pos := 0.5
		if span > 0 {
			pos = a.CollectedAt.Sub(first).Seconds() / span
		}
		xs[i] = histLeft + 20 + pos*(histRight-histLeft-40)
	}
	// Le dernier audit est toujours étiqueté ; les autres de gauche à droite,
	// s'ils restent à distance du précédent et du dernier.
	end := len(all) - 1
	prev := -float64(histLabelGap)
	for i, a := range all {
		label := i == end || (xs[i]-prev >= histLabelGap && xs[end]-xs[i] >= histLabelGap)
		if label {
			prev = xs[i]
		}
		p := HistoryPoint{
			When: a.CollectedAt.Local().Format(layout), Score: fmt.Sprintf("%.0f", a.Score),
			Level: a.Level, Failing: a.Failing, Indicative: a.Indicative,
			X: coord(xs[i]), Y: coord(y(a.Score)), VY: coord(y(a.Score) - 10), Label: label,
		}
		c.Hollow = c.Hollow || a.Indicative
		if i > 0 {
			c.Line += " "
		}
		c.Line += p.X + "," + p.Y
		c.Points = append(c.Points, p)
	}
	return c
}
