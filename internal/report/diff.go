// internal/report/diff.go
//
// Comparaison de deux rapports JSON d'un même domaine (rempart diff) : évolution
// du score global et par catégorie, puis, règle par règle, les défauts apparus,
// corrigés ou persistants, au niveau des objets.
//
// La comparaison porte sur les rapports et non sur les snapshots : elle reste
// possible quand les règles ont évolué entre deux audits (une règle absente
// d'un côté est signalée comme ajoutée ou retirée, sans être comptée comme un
// défaut apparu ou corrigé).
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

// DiffVersion est la version du format JSON de la comparaison.
const DiffVersion = 2

// Natures de changement d'une règle.
const (
	ChangeNewFailure = "new_failure" // conforme (ou non évaluée) avant, en défaut maintenant
	ChangeFixed      = "fixed"       // en défaut avant, conforme maintenant
	ChangeWorsened   = "worsened"    // en défaut des deux côtés, avec de nouveaux objets
	ChangeImproved   = "improved"    // en défaut des deux côtés, avec des objets corrigés et aucun nouveau
	ChangeMixed      = "mixed"       // en défaut des deux côtés, objets apparus et corrigés
	ChangeUnchanged  = "unchanged"   // même statut, mêmes objets
	ChangeStatus     = "status"      // autre changement de statut (évaluée / non évaluée / erreur)
	ChangeAdded      = "added"       // règle absente de l'ancien rapport
	ChangeRemoved    = "removed"     // règle absente du nouveau rapport
)

// ErrDomainMismatch signale deux rapports de domaines différents.
var ErrDomainMismatch = errors.New("les deux rapports ne portent pas sur le même domaine")

// Diff est le résultat de la comparaison.
type Diff struct {
	DiffVersion int       `json:"diff_version"`
	Domain      string    `json:"domain"`
	Old         ReportRef `json:"old"`
	New         ReportRef `json:"new"`
	ScoreDelta  float64   `json:"score_delta"`
	LevelDelta  int       `json:"level_delta"`

	// ScoreWithExceptionsDelta : écart du score « avec exceptions » (celui de
	// l'ancien rapport s'il n'en avait pas : son score mesuré). Absent si
	// aucun des deux rapports n'a de score avec exceptions. Purement
	// informatif : Regression() ne regarde que le score MESURÉ et les
	// constats, que les exceptions ne modifient jamais.
	ScoreWithExceptionsDelta *float64 `json:"score_with_exceptions_delta,omitempty"`

	Categories []CategoryDelta `json:"categories"`
	Rules      []RuleDelta     `json:"rules"` // règles qui ont changé (ChangeUnchanged exclu)
	Counts     map[string]int  `json:"counts"`

	// RequirementsCompared : les deux rapports portent une matrice de conformité
	// (v2.0) ; sinon Requirements est vide et rien n'a été comparé.
	RequirementsCompared bool               `json:"requirements_compared"`
	Requirements         []RequirementDelta `json:"requirements"` // exigences dont le statut a changé
	RequirementCounts    map[string]int     `json:"requirement_counts"`

	// NewObjects / FixedObjects : total d'objets en défaut apparus / corrigés
	// (hors règles ajoutées depuis l'ancien rapport).
	NewObjects   int `json:"new_objects"`
	FixedObjects int `json:"fixed_objects"`
}

// ReportRef résume un des deux rapports.
type ReportRef struct {
	GeneratedAt time.Time `json:"generated_at"`
	CollectedAt time.Time `json:"collected_at"`
	ToolVersion string    `json:"tool_version"`
	Score       float64   `json:"score"`
	Level       int       `json:"level"`
	Indicative  bool      `json:"indicative"`
	Failing     int       `json:"failing_rules"`
	// ScoreWithExceptions : score avec exceptions du rapport (absent sans --exceptions).
	ScoreWithExceptions *float64 `json:"score_with_exceptions,omitempty"`
}

// CategoryDelta compare une catégorie.
type CategoryDelta struct {
	ID       string  `json:"id"`
	Label    string  `json:"label"`
	OldScore float64 `json:"old_score"`
	NewScore float64 `json:"new_score"`
	Delta    float64 `json:"delta"`
	OldLevel int     `json:"old_level"`
	NewLevel int     `json:"new_level"`
}

// RuleDelta décrit le changement d'une règle.
type RuleDelta struct {
	RuleID       string   `json:"rule_id"`
	Title        string   `json:"title"`
	Category     string   `json:"category"`
	Severity     string   `json:"severity"`
	Change       string   `json:"change"`
	OldStatus    string   `json:"old_status,omitempty"`
	NewStatus    string   `json:"new_status,omitempty"`
	NewObjects   []string `json:"new_objects"`   // en défaut maintenant, pas avant
	FixedObjects []string `json:"fixed_objects"` // en défaut avant, plus maintenant
	StillFailing []string `json:"still_failing"` // en défaut des deux côtés
}

// Regression indique une dégradation : un défaut ou un objet en défaut est
// apparu, ou le niveau de maturité a baissé.
func (d *Diff) Regression() bool {
	return d.NewObjects > 0 || d.LevelDelta < 0 || d.Counts[ChangeNewFailure] > 0
}

// ReadReport lit un rapport JSON produit par « rempart analyze -o ».
func ReadReport(r io.Reader) (*Report, error) {
	dec := json.NewDecoder(r)
	var in struct {
		Report
		Kind string `json:"kind"`
	}
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("rapport JSON illisible : %w", err)
	}
	if in.Kind != "" {
		return nil, fmt.Errorf("rapport de type %q (forêt) : utiliser ReadAnyReport", in.Kind)
	}
	if err := checkReportVersion(in.ReportVersion); err != nil {
		return nil, err
	}
	rep := in.Report
	return &rep, nil
}

// Compare compare deux rapports. Le domaine doit être le même (nom DNS, et SID
// s'il est connu des deux côtés) sauf si force est vrai.
func Compare(oldR, newR *Report, force bool) (*Diff, error) {
	if !force && !sameDomain(oldR.Domain, newR.Domain) {
		return nil, fmt.Errorf("%w (%s, %s) : ajouter --force pour comparer quand même", ErrDomainMismatch, oldR.Domain.DNSName, newR.Domain.DNSName)
	}
	d := &Diff{
		DiffVersion: DiffVersion, Domain: newR.Domain.DNSName,
		Old: ref(oldR), New: ref(newR), Counts: map[string]int{},
		Categories: []CategoryDelta{}, Rules: []RuleDelta{},
		Requirements: []RequirementDelta{}, RequirementCounts: map[string]int{},
	}
	d.ScoreDelta = round1(newR.Score.Score - oldR.Score.Score)
	if d.Old.ScoreWithExceptions != nil || d.New.ScoreWithExceptions != nil {
		oe, ne := oldR.Score.Score, newR.Score.Score
		if d.Old.ScoreWithExceptions != nil {
			oe = *d.Old.ScoreWithExceptions
		}
		if d.New.ScoreWithExceptions != nil {
			ne = *d.New.ScoreWithExceptions
		}
		v := round1(ne - oe)
		d.ScoreWithExceptionsDelta = &v
	}
	d.LevelDelta = newR.Score.Level - oldR.Score.Level

	oldCats := map[string]int{}
	for i, c := range oldR.Score.Categories {
		oldCats[c.ID] = i
	}
	for _, c := range newR.Score.Categories {
		cd := CategoryDelta{ID: c.ID, Label: c.Label, NewScore: c.Score, NewLevel: c.Level}
		if i, ok := oldCats[c.ID]; ok {
			o := oldR.Score.Categories[i]
			cd.OldScore, cd.OldLevel = o.Score, o.Level
		}
		cd.Delta = round1(cd.NewScore - cd.OldScore)
		d.Categories = append(d.Categories, cd)
	}

	oldF := map[string]Finding{}
	for _, f := range oldR.Findings {
		oldF[f.RuleID] = f
	}
	seen := map[string]bool{}
	for _, nf := range newR.Findings {
		seen[nf.RuleID] = true
		of, existed := oldF[nf.RuleID]
		rd := compareRule(of, nf, existed)
		d.Counts[rd.Change]++
		// Les objets d'une règle ajoutée ne sont pas une régression : ils
		// n'étaient pas mesurés lors de l'ancien audit.
		if rd.Change != ChangeAdded {
			d.NewObjects += len(rd.NewObjects)
		}
		d.FixedObjects += len(rd.FixedObjects)
		if rd.Change != ChangeUnchanged {
			d.Rules = append(d.Rules, rd)
		}
	}
	for _, of := range oldR.Findings {
		if seen[of.RuleID] {
			continue
		}
		rd := RuleDelta{RuleID: of.RuleID, Title: of.Title, Category: of.Category, Severity: of.Severity,
			Change: ChangeRemoved, OldStatus: of.Status,
			NewObjects: []string{}, FixedObjects: []string{}, StillFailing: []string{}}
		d.Counts[ChangeRemoved]++
		d.Rules = append(d.Rules, rd)
	}
	compareRequirements(d, oldR, newR)
	sort.SliceStable(d.Rules, func(i, j int) bool {
		a, b := d.Rules[i], d.Rules[j]
		if changeRank[a.Change] != changeRank[b.Change] {
			return changeRank[a.Change] < changeRank[b.Change]
		}
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] < sevRank[b.Severity]
		}
		return a.RuleID < b.RuleID
	})
	return d, nil
}

var changeRank = map[string]int{
	ChangeNewFailure: 0, ChangeWorsened: 1, ChangeMixed: 2, ChangeStatus: 3,
	ChangeImproved: 4, ChangeFixed: 5, ChangeAdded: 6, ChangeRemoved: 7, ChangeUnchanged: 8,
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// compareRule classe le changement d'une règle présente dans le nouveau rapport.
func compareRule(of, nf Finding, existed bool) RuleDelta {
	rd := RuleDelta{RuleID: nf.RuleID, Title: nf.Title, Category: nf.Category, Severity: nf.Severity,
		NewStatus: nf.Status, NewObjects: []string{}, FixedObjects: []string{}, StillFailing: []string{}}
	newObjs := objects(nf)
	if !existed {
		rd.Change = ChangeAdded
		if nf.Status == "fail" {
			rd.NewObjects = sortedKeys(newObjs)
		}
		return rd
	}
	rd.OldStatus = of.Status
	oldObjs := objects(of)
	for o := range newObjs {
		if oldObjs[o] {
			rd.StillFailing = append(rd.StillFailing, o)
		} else if of.Status != "not_evaluated" && of.Status != "error" && !slices.Contains(of.Unread, o) {
			// Un objet n'est « nouveau » que si l'ancien audit pouvait le voir.
			rd.NewObjects = append(rd.NewObjects, o)
		}
	}
	if nf.Status != "not_evaluated" && nf.Status != "error" {
		for o := range oldObjs {
			// Un objet non lu n'est pas « corrigé ».
			if !newObjs[o] && !slices.Contains(nf.Unread, o) {
				rd.FixedObjects = append(rd.FixedObjects, o)
			}
		}
	}
	sort.Strings(rd.NewObjects)
	sort.Strings(rd.FixedObjects)
	sort.Strings(rd.StillFailing)

	switch {
	case of.Status == "fail" && nf.Status == "fail":
		switch {
		case len(rd.NewObjects) > 0 && len(rd.FixedObjects) > 0:
			rd.Change = ChangeMixed
		case len(rd.NewObjects) > 0:
			rd.Change = ChangeWorsened
		case len(rd.FixedObjects) > 0:
			rd.Change = ChangeImproved
		default:
			rd.Change = ChangeUnchanged
		}
	case nf.Status == "fail" && of.Status == "pass":
		rd.Change = ChangeNewFailure
	case of.Status == "fail" && nf.Status == "pass":
		rd.Change = ChangeFixed
	case of.Status == nf.Status:
		rd.Change = ChangeUnchanged
	default:
		rd.Change = ChangeStatus
	}
	return rd
}

func objects(f Finding) map[string]bool {
	m := map[string]bool{}
	if f.Status != "fail" {
		return m
	}
	for _, x := range f.Matches {
		m[x.Object] = true
	}
	return m
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func ref(r *Report) ReportRef {
	ref := ReportRef{
		GeneratedAt: r.GeneratedAt, CollectedAt: r.Collection.StartedAt, ToolVersion: r.Tool.Version,
		Score: r.Score.Score, Level: r.Score.Level, Indicative: r.Score.Indicative,
	}
	if r.ScoreWithExceptions != nil {
		v := r.ScoreWithExceptions.Score
		ref.ScoreWithExceptions = &v
	}
	for _, f := range r.Findings {
		if f.Status == "fail" {
			ref.Failing++
		}
	}
	return ref
}

func sameDomain(a, b Domain) bool {
	if !strings.EqualFold(a.DNSName, b.DNSName) {
		return false
	}
	return a.SID == "" || b.SID == "" || a.SID == b.SID
}

func round1(f float64) float64 {
	if f < 0 {
		return -float64(int64(-f*10+0.5)) / 10
	}
	return float64(int64(f*10+0.5)) / 10
}

// WriteJSON écrit la comparaison, indentée.
func (d *Diff) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// WriteFile écrit la comparaison JSON de façon atomique, réservée au compte courant.
func (d *Diff) WriteFile(path string) error {
	return writeAtomic(path, ".rempart-diff-*.json", d.WriteJSON)
}

// WriteText écrit un résumé lisible.
func (d *Diff) WriteText(w io.Writer) error {
	ew := &errWriter{w: w}
	ew.printf("Domaine %s : audit du %s comparé à celui du %s\n", d.Domain,
		d.New.CollectedAt.Local().Format("02/01/2006 15:04"), d.Old.CollectedAt.Local().Format("02/01/2006 15:04"))
	ew.printf("Score %.0f -> %.0f (%s), niveau %d -> %d", d.Old.Score, d.New.Score, signed(d.ScoreDelta), d.Old.Level, d.New.Level)
	if d.Old.Indicative || d.New.Indicative {
		ew.printf(" (score indicatif d'un côté au moins)")
	}
	ew.printf("\n")
	if d.ScoreWithExceptionsDelta != nil {
		ew.printf("Score avec exceptions %.1f -> %.1f (%s)\n", effectiveScore(d.Old), effectiveScore(d.New), signed(*d.ScoreWithExceptionsDelta))
	}
	for _, c := range d.Categories {
		if c.Delta != 0 || c.OldLevel != c.NewLevel {
			ew.printf("  %-22s %5.1f -> %5.1f  (%s), niveau %d -> %d\n", c.Label, c.OldScore, c.NewScore, signed(c.Delta), c.OldLevel, c.NewLevel)
		}
	}
	ew.printf("\n%d défaut(s) apparu(s), %d aggravé(s), %d corrigé(s), %d amélioré(s) ; objets : +%d en défaut, -%d corrigés\n",
		d.Counts[ChangeNewFailure], d.Counts[ChangeWorsened]+d.Counts[ChangeMixed], d.Counts[ChangeFixed],
		d.Counts[ChangeImproved], d.NewObjects, d.FixedObjects)
	if len(d.Rules) == 0 {
		ew.printf("Aucun changement de règle.\n")
		d.writeRequirementsText(ew)
		return ew.err
	}
	for _, r := range d.Rules {
		ew.printf("\n[%s] %s (%s) : %s\n", changeLabels[r.Change], r.RuleID, r.Severity, r.Title)
		if r.Change == ChangeStatus || r.Change == ChangeAdded || r.Change == ChangeRemoved {
			ew.printf("  statut : %s -> %s\n", orDash(r.OldStatus), orDash(r.NewStatus))
		}
		if len(r.NewObjects) > 0 {
			ew.printf("  + %s\n", strings.Join(r.NewObjects, ", "))
		}
		if len(r.FixedObjects) > 0 {
			ew.printf("  - %s\n", strings.Join(r.FixedObjects, ", "))
		}
		if len(r.StillFailing) > 0 {
			ew.printf("  = %d objet(s) toujours en défaut\n", len(r.StillFailing))
		}
	}
	d.writeRequirementsText(ew)
	return ew.err
}

// effectiveScore : score avec exceptions s'il existe, sinon score mesuré.
func effectiveScore(r ReportRef) float64 {
	if r.ScoreWithExceptions != nil {
		return *r.ScoreWithExceptions
	}
	return r.Score
}

var changeLabels = map[string]string{
	ChangeNewFailure: "NOUVEAU DÉFAUT", ChangeWorsened: "AGGRAVÉ", ChangeMixed: "MODIFIÉ",
	ChangeImproved: "AMÉLIORÉ", ChangeFixed: "CORRIGÉ", ChangeStatus: "STATUT",
	ChangeAdded: "RÈGLE AJOUTÉE", ChangeRemoved: "RÈGLE RETIRÉE", ChangeUnchanged: "INCHANGÉ",
}

func signed(f float64) string {
	if f > 0 {
		return fmt.Sprintf("+%.1f", f)
	}
	return fmt.Sprintf("%.1f", f)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// errWriter retient la première erreur d'écriture.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, a ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, a...)
	}
}
