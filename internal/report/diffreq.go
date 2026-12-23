// internal/report/diffreq.go
//
// Delta par exigence (matrice de conformité, v2.0) pour « rempart diff » et la
// tendance du rapport HTML : exigence passée en défaut, corrigée, acceptée par
// une exception, ou dont l'acceptation est perdue (exception expirée, ou
// nouvel objet en défaut non couvert).
//
// Ce delta est informatif : Diff.Regression() ne le regarde pas. Une
// exigence ne passe en défaut que si une règle liée a un défaut ouvert ; le
// défaut lui-même est déjà compté au niveau de la règle, à partir des constats
// bruts que les exceptions ne modifient jamais.
package report

import (
	"fmt"
	"sort"

	"github.com/adham-baomar/rempart/internal/compliance"
)

// Natures de changement d'une exigence.
const (
	ReqNewFailure = "new_failure" // pas en défaut avant, en défaut maintenant
	ReqFixed      = "fixed"       // en défaut avant, conforme (ou non applicable) maintenant
	ReqAccepted   = "accepted"    // en défaut avant, tous les défauts acceptés maintenant
	ReqExpired    = "expired"     // acceptée avant, de nouveau en défaut (exception expirée ou nouvel objet)
	ReqStatus     = "status"      // autre changement de statut
	ReqAdded      = "added"       // exigence absente de l'ancien rapport
	ReqRemoved    = "removed"     // exigence absente du nouveau rapport
	ReqUnchanged  = "unchanged"
)

// RequirementDelta décrit le changement d'une exigence.
type RequirementDelta struct {
	Framework string `json:"framework"`
	ID        string `json:"id"`
	Control   string `json:"control"`
	Title     string `json:"title"`
	Change    string `json:"change"`
	OldStatus string `json:"old_status,omitempty"`
	NewStatus string `json:"new_status,omitempty"`
}

var reqRank = map[string]int{ReqNewFailure: 0, ReqExpired: 1, ReqStatus: 2, ReqAccepted: 3, ReqFixed: 4, ReqAdded: 5, ReqRemoved: 6, ReqUnchanged: 7}

func reqKey(r compliance.RequirementResult) string { return r.Framework + "\x00" + r.ID }

func classifyRequirement(oldS, newS string) string {
	switch {
	case oldS == newS:
		return ReqUnchanged
	case newS == compliance.StatusNonCompliant && oldS == compliance.StatusAccepted:
		return ReqExpired
	case newS == compliance.StatusNonCompliant:
		return ReqNewFailure
	case oldS == compliance.StatusNonCompliant && newS == compliance.StatusAccepted:
		return ReqAccepted
	case oldS == compliance.StatusNonCompliant && (newS == compliance.StatusCompliant || newS == compliance.StatusNotApplicable):
		return ReqFixed
	default:
		return ReqStatus
	}
}

func compareRequirements(d *Diff, oldR, newR *Report) {
	if oldR.Compliance == nil || newR.Compliance == nil {
		return
	}
	d.RequirementsCompared = true
	olds := map[string]compliance.RequirementResult{}
	for _, q := range oldR.Compliance.Requirements {
		olds[reqKey(q)] = q
	}
	seen := map[string]bool{}
	for _, q := range newR.Compliance.Requirements {
		k := reqKey(q)
		seen[k] = true
		rd := RequirementDelta{Framework: q.Framework, ID: q.ID, Control: q.Control, Title: q.Title, NewStatus: q.Status}
		if o, ok := olds[k]; ok {
			rd.OldStatus = o.Status
			rd.Change = classifyRequirement(o.Status, q.Status)
		} else {
			rd.Change = ReqAdded
		}
		d.RequirementCounts[rd.Change]++
		if rd.Change != ReqUnchanged {
			d.Requirements = append(d.Requirements, rd)
		}
	}
	for _, o := range oldR.Compliance.Requirements {
		if !seen[reqKey(o)] {
			d.RequirementCounts[ReqRemoved]++
			d.Requirements = append(d.Requirements, RequirementDelta{Framework: o.Framework, ID: o.ID, Control: o.Control,
				Title: o.Title, Change: ReqRemoved, OldStatus: o.Status})
		}
	}
	sort.SliceStable(d.Requirements, func(i, j int) bool {
		a, b := d.Requirements[i], d.Requirements[j]
		if reqRank[a.Change] != reqRank[b.Change] {
			return reqRank[a.Change] < reqRank[b.Change]
		}
		if a.Framework != b.Framework {
			return a.Framework < b.Framework
		}
		return a.Control < b.Control
	})
}

var reqLabels = map[string]string{
	ReqNewFailure: "PASSÉE EN DÉFAUT", ReqFixed: "CORRIGÉE", ReqAccepted: "ACCEPTÉE", ReqExpired: "ACCEPTATION PERDUE",
	ReqStatus: "STATUT", ReqAdded: "EXIGENCE AJOUTÉE", ReqRemoved: "EXIGENCE RETIRÉE", ReqUnchanged: "INCHANGÉE",
}

// ReqStatusLabel donne le libellé français d'un statut d'exigence ("" : « - »).
func ReqStatusLabel(s string) string {
	if s == "" {
		return "-"
	}
	return compliance.Labels[s]
}

func (d *Diff) writeRequirementsText(ew *errWriter) {
	if !d.RequirementsCompared {
		ew.printf("\nExigences : non comparées (un des rapports n'a pas de matrice de conformité, produite par Rempart 2.0 et plus).\n")
		return
	}
	c := d.RequirementCounts
	ew.printf("\nExigences : %d passée(s) en défaut, %d corrigée(s), %d acceptée(s), %d acceptation(s) perdue(s) (exception expirée ou nouvel objet), %d autre(s) changement(s) de statut\n",
		c[ReqNewFailure], c[ReqFixed], c[ReqAccepted], c[ReqExpired], c[ReqStatus])
	for _, q := range d.Requirements {
		ew.printf("  [%s] %s %s : %s (%s -> %s)\n", reqLabels[q.Change], q.Framework, q.Control, q.Title, ReqStatusLabel(q.OldStatus), ReqStatusLabel(q.NewStatus))
	}
}

// Trend : repères d'affichage pour le rapport HTML (flèche et texte, jamais la
// couleur seule).

// Mark est la tendance d'un élément : classe CSS, flèche et libellé.
type Mark struct {
	Class, Arrow, Label string
}

var ruleMarks = map[string]Mark{
	ChangeNewFailure: {"tr-bad", "▼", "Nouveau défaut"},
	ChangeWorsened:   {"tr-bad", "▼", "Aggravé"},
	ChangeMixed:      {"tr-mixed", "◆", "Modifié"},
	ChangeImproved:   {"tr-good", "▲", "Amélioré"},
	ChangeFixed:      {"tr-good", "▲", "Corrigé"},
	ChangeStatus:     {"tr-mixed", "◆", "Statut modifié"},
	ChangeAdded:      {"tr-new", "✚", "Règle ajoutée"},
	ChangeRemoved:    {"tr-new", "✖", "Règle retirée"},
	ChangeUnchanged:  {"tr-same", "=", "Inchangé"},
}

var reqMarks = map[string]Mark{
	ReqNewFailure: {"tr-bad", "▼", "Passée en défaut"},
	ReqExpired:    {"tr-bad", "▼", "Acceptation perdue"},
	ReqFixed:      {"tr-good", "▲", "Corrigée"},
	ReqAccepted:   {"tr-acc", "●", "Acceptée"},
	ReqStatus:     {"tr-mixed", "◆", "Statut modifié"},
	ReqAdded:      {"tr-new", "✚", "Exigence ajoutée"},
	ReqRemoved:    {"tr-new", "✖", "Exigence retirée"},
	ReqUnchanged:  {"tr-same", "=", "Inchangée"},
}

// RuleMark donne la tendance d'une règle (inchangée si elle n'est pas dans la
// comparaison).
func (d *Diff) RuleMark(ruleID string) Mark {
	for _, r := range d.Rules {
		if r.RuleID == ruleID {
			return ruleMarks[r.Change]
		}
	}
	return ruleMarks[ChangeUnchanged]
}

// RuleMarkOf donne la tendance d'un changement de règle.
func RuleMarkOf(change string) Mark { return ruleMarks[change] }

// ReqMark donne la tendance d'une exigence.
func (d *Diff) ReqMark(framework, id string) Mark {
	if !d.RequirementsCompared {
		return Mark{}
	}
	for _, q := range d.Requirements {
		if q.Framework == framework && q.ID == id {
			return reqMarks[q.Change]
		}
	}
	return reqMarks[ReqUnchanged]
}

// ReqMarkOf donne la tendance d'un changement d'exigence.
func ReqMarkOf(change string) Mark { return reqMarks[change] }

// ScoreMark : tendance d'un écart de score (positif = mieux).
func ScoreMark(delta float64) Mark {
	switch {
	case delta > 0:
		return Mark{"tr-good", "▲", fmt.Sprintf("%+.1f", delta)}
	case delta < 0:
		return Mark{"tr-bad", "▼", fmt.Sprintf("%+.1f", delta)}
	}
	return Mark{"tr-same", "=", "0.0"}
}

// AttachTrend compare le rapport à un rapport antérieur et mémorise la
// tendance pour le rapport HTML.
func (r *Report) AttachTrend(old *Report, force bool) (*Diff, error) {
	d, err := Compare(old, r, force)
	if err != nil {
		return nil, err
	}
	r.Trend = d
	return d, nil
}

// AttachTrend compare la forêt à un rapport de forêt antérieur ; chaque domaine
// présent des deux côtés reçoit sa propre tendance.
func (fr *ForestReport) AttachTrend(old *ForestReport, force bool) (*ForestDiff, error) {
	d, err := CompareForest(old, fr, force)
	if err != nil {
		return nil, err
	}
	fr.Trend = d
	byName := map[string]*Diff{}
	for _, dd := range d.Domains {
		byName[dd.Domain] = dd
	}
	for _, r := range fr.Domains {
		r.Trend = byName[r.Domain.DNSName]
	}
	return d, nil
}
