// internal/scoring/score.go
//
// Score de sécurité, de 0 (critique) à 100 (état de l'art), selon la formule
// de docs/PHASE1-ARCHITECTURE.md §5 :
//
//   - la maturité ANSSI fixe une bande : le niveau N n'est atteint que si aucune
//     règle en défaut n'est de niveau inférieur à N ;
//   - un score brut pondéré place le domaine à l'intérieur de sa bande, pour que
//     chaque correction fasse bouger le score ;
//   - corriger un constat ne fait jamais baisser le score (monotonie, vérifiée
//     par les tests).
//
// Une catégorie sans aucune règle évaluée est exclue du calcul et les poids des
// autres catégories sont renormalisés. Le score est marqué « indicatif » si la
// couverture (poids évalué / poids applicable) est sous 70 % ou si une catégorie
// n'a aucune règle évaluée.
package scoring

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Categories dans l'ordre d'affichage, avec leur poids α et leur libellé.
var Categories = []Category{
	{ID: "privileged_accounts", Label: "Comptes privilégiés", Alpha: 0.25},
	{ID: "kerberos", Label: "Kerberos", Alpha: 0.20},
	{ID: "pki_adcs", Label: "PKI / AD CS", Alpha: 0.20},
	{ID: "acl_delegation", Label: "ACL et délégations", Alpha: 0.20},
	{ID: "protocols_gpo", Label: "Protocoles et GPO", Alpha: 0.15},
}

// Category décrit une catégorie de règles.
type Category struct {
	ID    string  `json:"id"`
	Label string  `json:"label"`
	Alpha float64 `json:"alpha"`
}

// bands donne B(0) à B(5).
var bands = [6]float64{0, 25, 50, 75, 90, 100}

// CoverageThreshold est la couverture minimale d'un score non indicatif.
const CoverageThreshold = 0.7

const tier0Factor = 1.5

// Input est le résultat d'une règle, réduit à ce dont le score a besoin.
type Input struct {
	RuleID     string
	Category   string
	Severity   string
	ANSSILevel int // 1 à 4
	Weight     int // 1 à 10
	Saturation int // K, 10 par défaut
	Effort     int // 1 à 5, pour les gains rapides
	Evaluated  bool
	Failing    int  // objets en défaut
	Tier0      bool // au moins un objet en défaut est Tier 0
}

// RuleScore détaille la contribution d'une règle.
type RuleScore struct {
	RuleID   string  `json:"rule_id"`
	Exposure float64 `json:"exposure"`
	Penalty  float64 `json:"penalty"`
}

// CategoryScore est le score d'une catégorie.
type CategoryScore struct {
	Category
	Evaluated bool    `json:"evaluated"` // au moins une règle évaluée
	Raw       float64 `json:"raw"`       // R_c
	Level     int     `json:"level"`     // M_c, 1 à 5
	Score     float64 `json:"score"`     // S_c
	Rules     int     `json:"rules"`     // règles évaluées
	Failing   int     `json:"failing"`   // règles en défaut
}

// QuickWin est une correction (ou un paquet de corrections) et son gain.
type QuickWin struct {
	RuleIDs []string `json:"rule_ids"`
	Gain    float64  `json:"gain"`   // points de score global gagnés
	Effort  int      `json:"effort"` // somme des efforts
	Ratio   float64  `json:"ratio"`  // gain / effort
}

// Result est le score complet.
type Result struct {
	Score      float64 `json:"score"`    // S, 0 à 100
	Raw        float64 `json:"raw"`      // R
	Level      int     `json:"level"`    // M, 1 à 5
	Coverage   float64 `json:"coverage"` // C, 0 à 1
	Indicative bool    `json:"indicative"`
	// IndicativeReason explique un score indicatif : couverture insuffisante ou
	// catégorie sans aucune règle évaluée.
	IndicativeReason string          `json:"indicative_reason,omitempty"`
	Categories       []CategoryScore `json:"categories"`
	Rules            []RuleScore     `json:"rules"`
	QuickWins        []QuickWin      `json:"quick_wins"`
	// Blocking regroupe les règles qui retiennent le domaine à son niveau
	// actuel : il faut toutes les corriger pour changer de bande.
	Blocking *QuickWin `json:"blocking,omitempty"`
}

// exposure calcule e_r.
func exposure(in Input) float64 {
	if in.Failing <= 0 {
		return 0
	}
	if in.Severity == "critical" {
		return 1
	}
	k := in.Saturation
	if k <= 0 {
		k = 10
	}
	ratio := math.Log2(1+float64(in.Failing)) / math.Log2(1+float64(k))
	return 0.6 + 0.4*math.Min(1, ratio)
}

func penalty(in Input) float64 {
	t := 1.0
	if in.Tier0 {
		t = tier0Factor
	}
	w := float64(in.Weight)
	return math.Min(w, w*exposure(in)*t)
}

func band(level int, raw float64) float64 {
	if level < 1 {
		level = 1
	}
	if level > 5 {
		level = 5
	}
	return bands[level-1] + (bands[level]-bands[level-1])*raw/100
}

// compute calcule le score sans les gains rapides.
func compute(inputs []Input) Result {
	res := Result{Level: 5}
	byCat := map[string]*CategoryScore{}
	sumW, sumP := map[string]float64{}, map[string]float64{}
	var applicable, evaluated float64

	for _, c := range Categories {
		cs := &CategoryScore{Category: c, Level: 5}
		byCat[c.ID] = cs
	}
	for _, in := range inputs {
		applicable += float64(in.Weight)
		if !in.Evaluated {
			continue
		}
		evaluated += float64(in.Weight)
		cs, ok := byCat[in.Category]
		if !ok {
			continue
		}
		p := penalty(in)
		res.Rules = append(res.Rules, RuleScore{RuleID: in.RuleID, Exposure: round(exposure(in), 4), Penalty: round(p, 4)})
		cs.Evaluated = true
		cs.Rules++
		sumW[in.Category] += float64(in.Weight)
		sumP[in.Category] += p
		if in.Failing > 0 {
			cs.Failing++
			if in.ANSSILevel < cs.Level {
				cs.Level = in.ANSSILevel
			}
		}
	}

	var alphaSum, raw float64
	for _, c := range Categories {
		cs := byCat[c.ID]
		if cs.Evaluated {
			cs.Raw = 100 * (1 - sumP[c.ID]/sumW[c.ID])
			cs.Score = round(band(cs.Level, cs.Raw), 1)
			alphaSum += c.Alpha
			raw += c.Alpha * cs.Raw
			if cs.Level < res.Level {
				res.Level = cs.Level
			}
			cs.Raw = round(cs.Raw, 1)
		}
		res.Categories = append(res.Categories, *cs)
	}
	if alphaSum > 0 {
		res.Raw = raw / alphaSum
	} else {
		res.Raw = 100
	}
	res.Score = round(band(res.Level, res.Raw), 1)
	res.Raw = round(res.Raw, 1)
	if applicable > 0 {
		res.Coverage = round(evaluated/applicable, 3)
	}
	var missing []string
	for _, c := range res.Categories {
		if !c.Evaluated {
			missing = append(missing, c.Label)
		}
	}
	switch {
	case res.Coverage < CoverageThreshold:
		res.Indicative = true
		res.IndicativeReason = fmt.Sprintf("seules %.0f %% des règles applicables (en poids) ont été évaluées", res.Coverage*100)
	case len(missing) > 0:
		res.Indicative = true
		res.IndicativeReason = "aucune règle évaluée pour : " + strings.Join(missing, ", ")
	}
	return res
}

// Compute calcule le score et les gains rapides.
func Compute(inputs []Input) Result {
	res := compute(inputs)
	res.QuickWins = quickWins(inputs, 5)
	if res.QuickWins == nil {
		res.QuickWins = []QuickWin{}
	}
	if res.Rules == nil {
		res.Rules = []RuleScore{}
	}
	res.Blocking = blocking(inputs, res)
	return res
}

// fixed renvoie une copie des entrées où les règles données sont corrigées.
func fixed(inputs []Input, ids map[string]bool) []Input {
	out := make([]Input, len(inputs))
	copy(out, inputs)
	for i := range out {
		if ids[out[i].RuleID] {
			out[i].Failing, out[i].Tier0 = 0, false
		}
	}
	return out
}

// quickWins choisit, de façon gloutonne et en recalculant après chaque choix,
// les corrections au meilleur rapport gain / effort.
func quickWins(inputs []Input, n int) []QuickWin {
	var wins []QuickWin
	done := map[string]bool{}
	current := compute(inputs).Score
	for len(wins) < n {
		var best *QuickWin
		for _, in := range inputs {
			if !in.Evaluated || in.Failing == 0 || done[in.RuleID] {
				continue
			}
			trial := map[string]bool{in.RuleID: true}
			for k := range done {
				trial[k] = true
			}
			gain := compute(fixed(inputs, trial)).Score - current
			effort := max(in.Effort, 1)
			qw := QuickWin{RuleIDs: []string{in.RuleID}, Gain: round(gain, 1), Effort: effort, Ratio: round(gain/float64(effort), 2)}
			if best == nil || qw.Ratio > best.Ratio || (qw.Ratio == best.Ratio && qw.RuleIDs[0] < best.RuleIDs[0]) {
				best = &qw
			}
		}
		if best == nil {
			break
		}
		done[best.RuleIDs[0]] = true
		current = compute(fixed(inputs, done)).Score
		wins = append(wins, *best)
	}
	return wins
}

// blocking regroupe les règles en défaut du niveau courant.
func blocking(inputs []Input, res Result) *QuickWin {
	if res.Level >= 5 {
		return nil
	}
	ids := map[string]bool{}
	qw := &QuickWin{}
	for _, in := range inputs {
		if in.Evaluated && in.Failing > 0 && in.ANSSILevel == res.Level {
			ids[in.RuleID] = true
			qw.RuleIDs = append(qw.RuleIDs, in.RuleID)
			qw.Effort += max(in.Effort, 1)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(qw.RuleIDs)
	qw.Gain = round(compute(fixed(inputs, ids)).Score-res.Score, 1)
	qw.Ratio = round(qw.Gain/float64(qw.Effort), 2)
	return qw
}

func round(v float64, digits int) float64 {
	p := math.Pow(10, float64(digits))
	return math.Round(v*p) / p
}
