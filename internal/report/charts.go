// internal/report/charts.go
//
// Graphiques du rapport HTML (v3.4), en SVG produit par Go : aucune
// bibliothèque, aucun script, aucun attribut « style » (la CSP n'autorise que
// la feuille de style intégrée). Jauge du score, radar par domaine et matrice
// gravité × effort des défauts. Tout est dérivé du score et des constats ;
// rien n'est ajouté au JSON. Les valeurs restent lisibles sans les couleurs :
// elles sont écrites, et le tableau des catégories les reprend.
package report

import (
	"fmt"
	"math"
	"strings"
)

// Géométrie du radar (unités du viewBox).
const (
	radarW, radarH   = 420.0, 270.0
	radarCX, radarCY = 210.0, 140.0
	radarR           = 92.0
	radarMinAxes     = 3 // en dessous, une surface n'a pas de sens
)

// RadarAxis est un domaine du radar.
type RadarAxis struct {
	Label, Value string
	X2, Y2       string // extrémité de l'axe
	PX, PY       string // point de la valeur
	LX, LY, VY   string // libellé et valeur
	Anchor       string
	Evaluated    bool
}

// Radar est le profil des scores par domaine.
type Radar struct {
	ViewBox string
	Rings   []string // polygones à 25, 50, 75 et 100
	Axes    []RadarAxis
	Area    string // polygone des domaines évalués
}

// MatrixCell est le nombre de règles en défaut d'une gravité et d'un effort.
type MatrixCell struct {
	N       int
	X, Y    int
	CX, CY  int
	Opacity string
	Title   string
}

// MatrixLabel est un libellé de ligne ou de colonne.
type MatrixLabel struct {
	Text string
	X, Y int
}

// Matrix croise gravité (lignes) et effort de correction (colonnes).
type Matrix struct {
	ViewBox    string
	Rows, Cols []MatrixLabel
	Cells      []MatrixCell
	Total      int
}

// Charts regroupe les graphiques d'un domaine.
type Charts struct {
	Gauge  string // stroke-dasharray de la jauge, sur une longueur de 100
	Radar  *Radar
	Matrix *Matrix
}

func coord(f float64) string { return fmt.Sprintf("%.1f", f) }

// Charts calcule les graphiques du domaine.
func (r *Report) Charts() Charts {
	return Charts{
		Gauge:  coord(math.Max(0, math.Min(100, r.Score.Score))) + " 100",
		Radar:  r.radar(),
		Matrix: r.defectMatrix(),
	}
}

func (r *Report) radar() *Radar {
	cats := r.Score.Categories
	n, evaluated := len(cats), 0
	for _, c := range cats {
		if c.Evaluated {
			evaluated++
		}
	}
	if evaluated < radarMinAxes {
		return nil
	}
	at := func(i int, radius float64) (float64, float64) {
		a := 2*math.Pi*float64(i)/float64(n) - math.Pi/2 // premier axe en haut
		return radarCX + radius*math.Cos(a), radarCY + radius*math.Sin(a)
	}
	point := func(i int, radius float64) string {
		x, y := at(i, radius)
		return coord(x) + "," + coord(y)
	}
	v := &Radar{ViewBox: fmt.Sprintf("0 0 %.0f %.0f", radarW, radarH)}
	for _, pct := range []float64{25, 50, 75, 100} {
		ring := make([]string, n)
		for i := range ring {
			ring[i] = point(i, radarR*pct/100)
		}
		v.Rings = append(v.Rings, strings.Join(ring, " "))
	}
	var area []string
	for i, c := range cats {
		x2, y2 := at(i, radarR)
		lx, ly := at(i, radarR+14)
		axis := RadarAxis{Label: c.Label, Value: "n/a", X2: coord(x2), Y2: coord(y2), Anchor: "middle", Evaluated: c.Evaluated}
		switch {
		case lx > radarCX+10:
			axis.Anchor = "start"
		case lx < radarCX-10:
			axis.Anchor = "end"
		}
		// Au-dessus du centre, les deux lignes montent ; en dessous, elles descendent.
		switch {
		case ly < radarCY-radarR:
			ly -= 14
		case ly > radarCY:
			ly += 8
		}
		axis.LX, axis.LY, axis.VY = coord(lx), coord(ly), coord(ly+14)
		if c.Evaluated {
			px, py := at(i, radarR*math.Max(0, math.Min(100, c.Score))/100)
			axis.PX, axis.PY, axis.Value = coord(px), coord(py), fmt.Sprintf("%.0f", c.Score)
			area = append(area, coord(px)+","+coord(py))
		}
		v.Axes = append(v.Axes, axis)
	}
	v.Area = strings.Join(area, " ")
	return v
}

// Cases de la matrice (unités du viewBox).
const (
	matrixLeft, matrixTop = 80, 22
	matrixW, matrixH      = 62, 34
	matrixMinEffort       = 4
)

// defectMatrix compte les règles en défaut non entièrement acceptées, comme la
// synthèse pour la direction.
func (r *Report) defectMatrix() *Matrix {
	counts := map[string]map[int]int{}
	efforts, peak, total := matrixMinEffort, 0, 0
	for _, f := range r.Findings {
		if f.Status != "fail" || f.FullyAccepted {
			continue
		}
		e := max(1, f.Remediation.Effort)
		if counts[f.Severity] == nil {
			counts[f.Severity] = map[int]int{}
		}
		counts[f.Severity][e]++
		efforts, peak, total = max(efforts, e), max(peak, counts[f.Severity][e]), total+1
	}
	if total == 0 {
		return nil
	}
	m := &Matrix{Total: total}
	row := 0
	for _, s := range severities {
		if s == "info" && counts[s] == nil {
			continue
		}
		y := matrixTop + row*matrixH
		label := labelOr(severityLabels, s)
		m.Rows = append(m.Rows, MatrixLabel{Text: label, X: matrixLeft - 8, Y: y + matrixH/2 + 4})
		for e := 1; e <= efforts; e++ {
			x := matrixLeft + (e-1)*matrixW
			n := counts[s][e]
			c := MatrixCell{N: n, X: x, Y: y, CX: x + matrixW/2, CY: y + matrixH/2 + 4, Opacity: "0",
				Title: fmt.Sprintf("Gravité %s, effort %d : %d règle(s) en défaut", label, e, n)}
			if n > 0 {
				// Une seule teinte, plus dense quand il y a plus de défauts ; le
				// plafond garde le chiffre lisible.
				c.Opacity = fmt.Sprintf("%.2f", 0.15+0.4*float64(n)/float64(peak))
			}
			m.Cells = append(m.Cells, c)
		}
		row++
	}
	for e := 1; e <= efforts; e++ {
		m.Cols = append(m.Cols, MatrixLabel{Text: fmt.Sprintf("effort %d", e), X: matrixLeft + (e-1)*matrixW + matrixW/2, Y: matrixTop - 8})
	}
	m.ViewBox = fmt.Sprintf("0 0 %d %d", matrixLeft+efforts*matrixW, matrixTop+row*matrixH)
	return m
}
