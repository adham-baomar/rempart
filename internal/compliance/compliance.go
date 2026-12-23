// internal/compliance/compliance.go
//
// Matrice de conformité : pour chaque exigence d'un référentiel (point de
// contrôle ANSSI, contrôle CIS), les règles Rempart qui la vérifient, leur
// statut et la preuve (objet, valeur lue, source de collecte).
//
// D'où viennent les exigences :
//   - ANSSI : déduites des références `references.anssi` des règles (une
//     exigence par point de contrôle `vulnN_*`, niveau = N) ;
//   - CIS et autres : fichiers requirements/*.yaml embarqués. Un identifiant de
//     règle inconnu dans ces fichiers est une erreur (détectée par les tests).
//
// Statut d'une exigence, calculé depuis les règles qui la composent :
//
//	non_compliant  au moins un objet en défaut non couvert par une exception ;
//	not_evaluated  aucun défaut ouvert, mais une règle non évaluée ou en erreur ;
//	accepted       tous les défauts sont couverts par une exception (--exceptions) ;
//	not_applicable toutes les règles ont réussi sans aucun objet dans leur portée
//	               (par exemple, pas d'AD CS dans le domaine) ;
//	compliant      toutes les règles évaluées sont conformes.
//
// Une exigence liée seulement par des règles « related » est marquée partielle :
// l'absence de défaut mesuré ne prouve pas la conformité complète.
package compliance

import (
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/requirements"
)

// Statuts d'une exigence.
const (
	StatusCompliant     = "compliant"
	StatusNonCompliant  = "non_compliant"
	StatusNotEvaluated  = "not_evaluated"
	StatusNotApplicable = "not_applicable"
	StatusAccepted      = "accepted"
)

// Statuses est l'ordre d'affichage des statuts.
var Statuses = []string{StatusCompliant, StatusNonCompliant, StatusNotEvaluated, StatusNotApplicable, StatusAccepted}

// Labels des statuts, en français.
var Labels = map[string]string{
	StatusCompliant: "Conforme", StatusNonCompliant: "En défaut", StatusNotEvaluated: "Non évalué",
	StatusNotApplicable: "Non applicable", StatusAccepted: "Accepté",
}

// Label donne le libellé d'affichage : une exigence conforme mais partielle
// n'affirme pas la conformité complète (les règles liées sont plus souples que
// l'exigence), elle devient « Aucun défaut mesuré ».
func (r RequirementResult) Label() string {
	if r.Status == StatusCompliant && r.Partial {
		return "Aucun défaut mesuré"
	}
	return Labels[r.Status]
}

// Identifiants des référentiels déduits des règles.
const (
	ANSSIFramework = "anssi-ad"
	anssiTitle     = "ANSSI, points de contrôle Active Directory"
)

// Matrix est la matrice d'un domaine.
type Matrix struct {
	Frameworks   []FrameworkSummary  `json:"frameworks"`
	Requirements []RequirementResult `json:"requirements"`
}

// FrameworkSummary compte les exigences d'un référentiel par statut.
type FrameworkSummary struct {
	ID      string         `json:"id"`
	Title   string         `json:"title"`
	Version string         `json:"version,omitempty"`
	Total   int            `json:"total"`
	ByState map[string]int `json:"by_status"`
	// Rate : conformes / (conformes + en défaut), de 0 à 1 ; absent si aucune
	// exigence n'a pu être évaluée.
	Rate *float64 `json:"rate,omitempty"`
}

// RequirementResult est le résultat d'une exigence.
type RequirementResult struct {
	ID        string       `json:"id"`
	Framework string       `json:"framework"`
	Control   string       `json:"control"`
	Confirmed bool         `json:"confirmed"`         // numéro de contrôle relu contre la source
	Profile   string       `json:"profile,omitempty"` // profil du référentiel (CIS : « L1 DC+MS »…)
	Title     string       `json:"title"`
	Level     int          `json:"level,omitempty"`
	Status    string       `json:"status"`
	Partial   bool         `json:"partial,omitempty"`
	Coverage  string       `json:"coverage"` // « règles évaluées / règles liées »
	Rules     []RuleResult `json:"rules"`
}

// RuleResult est le résultat d'une règle pour une exigence.
type RuleResult struct {
	ID       string     `json:"id"`
	Relation string     `json:"relation"` // exact ou related
	Title    string     `json:"title"`
	Status   string     `json:"status"` // statut de la règle : pass, fail, not_evaluated, error
	Reason   string     `json:"reason,omitempty"`
	Checked  int        `json:"checked"`
	Failing  int        `json:"failing"`            // objets en défaut, acceptés compris
	Accepted int        `json:"accepted,omitempty"` // dont objets couverts par une exception
	Sources  []string   `json:"sources"`            // sources de collecte exigées par la règle
	Evidence []Evidence `json:"evidence"`
}

// Evidence est la preuve d'un objet en défaut.
type Evidence struct {
	Object  string `json:"object"`
	Value   string `json:"value"`   // valeurs lues : « champ=valeur ; … »
	Message string `json:"message"` // constat lisible
	// Exception : exception qui accepte ce défaut (le défaut reste visible).
	Exception *exceptions.Ref `json:"exception,omitempty"`
}

type link struct {
	ID       string `yaml:"id"`
	Relation string `yaml:"relation"`
}

type requirement struct {
	ID        string `yaml:"id"`
	Control   string `yaml:"control"`
	Confirmed bool   `yaml:"confirmed"`
	Profile   string `yaml:"profile"`
	Title     string `yaml:"title"`
	Level     int    `yaml:"level"`
	Rules     []link `yaml:"rules"`
}

type framework struct {
	ID      string `yaml:"id"`
	Title   string `yaml:"title"`
	Version string `yaml:"version"`
}

type file struct {
	Framework    framework     `yaml:"framework"`
	Requirements []requirement `yaml:"requirements"`
}

type embedded struct {
	frameworks []framework
	reqs       map[string][]requirement // par référentiel
}

var (
	loadOnce sync.Once
	loaded   embedded
	loadErr  error
)

// loadEmbedded charge et valide les fichiers requirements/*.yaml (une fois).
func loadEmbedded() ([]framework, map[string][]requirement, error) {
	loadOnce.Do(func() { loaded, loadErr = parseFS(requirementset.FS) })
	return loaded.frameworks, loaded.reqs, loadErr
}

func parseFS(fsys fs.FS) (embedded, error) {
	out := embedded{reqs: map[string][]requirement{}}
	names, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return out, err
	}
	sort.Strings(names)
	seen := map[string]bool{}
	for _, name := range names {
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return out, err
		}
		var f file
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil {
			return out, fmt.Errorf("%s : %w", name, err)
		}
		if f.Framework.ID == "" || f.Framework.Title == "" {
			return out, fmt.Errorf("%s : framework.id et framework.title obligatoires", name)
		}
		out.frameworks = append(out.frameworks, f.Framework)
		for _, r := range f.Requirements {
			if r.ID == "" || r.Control == "" || r.Title == "" || len(r.Rules) == 0 {
				return out, fmt.Errorf("%s : exigence %q incomplète (id, control, title, rules)", name, r.ID)
			}
			if seen[r.ID] {
				return out, fmt.Errorf("%s : exigence %s en double", name, r.ID)
			}
			seen[r.ID] = true
			for _, l := range r.Rules {
				if l.Relation != "exact" && l.Relation != "related" {
					return out, fmt.Errorf("%s : %s : relation %q (exact ou related attendu)", name, r.ID, l.Relation)
				}
			}
			out.reqs[f.Framework.ID] = append(out.reqs[f.Framework.ID], r)
		}
	}
	return out, nil
}

// RuleRefs vérifie que toutes les règles citées existent ; elle sert aux tests
// et à `rempart rules` pour détecter une faute de frappe.
func RuleRefs(all []*rules.Rule) error {
	_, reqs, err := loadEmbedded()
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, r := range all {
		known[r.ID] = true
	}
	var bad []string
	for _, list := range reqs {
		for _, r := range list {
			for _, l := range r.Rules {
				if !known[l.ID] {
					bad = append(bad, r.ID+" → "+l.ID)
				}
			}
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("exigences liées à des règles inconnues : %s", strings.Join(bad, ", "))
	}
	return nil
}

// Evaluate construit la matrice d'un domaine à partir des constats.
func Evaluate(findings []rules.Finding) (*Matrix, error) {
	return EvaluateWith(findings, nil)
}

// EvaluateWith est Evaluate avec les exceptions d'un domaine (nil : aucune).
// Un défaut accepté reste dans les preuves, marqué de son exception, mais ne
// rend plus l'exigence « en défaut ».
func EvaluateWith(findings []rules.Finding, acc *exceptions.Applied) (*Matrix, error) {
	fws, embeddedReqs, err := loadEmbedded()
	if err != nil {
		return nil, err
	}
	byRule := map[string]rules.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
	}

	m := &Matrix{Frameworks: []FrameworkSummary{}, Requirements: []RequirementResult{}}
	add := m.add

	if reqs := anssiRequirements(findings, byRule, acc); len(reqs) > 0 {
		add(framework{ID: ANSSIFramework, Title: anssiTitle}, reqs)
	}
	for _, fw := range fws {
		var reqs []RequirementResult
		for _, r := range embeddedReqs[fw.ID] {
			reqs = append(reqs, evaluate(fw.ID, r.ID, r.Control, r.Confirmed, r.Title, r.Level, r.Rules, byRule, acc))
			reqs[len(reqs)-1].Profile = r.Profile
		}
		add(fw, reqs)
	}
	return m, nil
}

// add ajoute un référentiel et ses exigences, avec le décompte par statut.
func (m *Matrix) add(fw framework, reqs []RequirementResult) {
	sum := FrameworkSummary{ID: fw.ID, Title: fw.Title, Version: fw.Version, Total: len(reqs), ByState: map[string]int{}}
	for _, r := range reqs {
		sum.ByState[r.Status]++
	}
	if n := sum.ByState[StatusCompliant] + sum.ByState[StatusNonCompliant]; n > 0 {
		rate := float64(sum.ByState[StatusCompliant]) / float64(n)
		sum.Rate = &rate
	}
	m.Frameworks = append(m.Frameworks, sum)
	m.Requirements = append(m.Requirements, reqs...)
}

// anssiRequirements déduit les exigences ANSSI des références des règles.
func anssiRequirements(findings []rules.Finding, byRule map[string]rules.Finding, acc *exceptions.Applied) []RequirementResult {
	type anssiReq struct {
		links []link
		level int
	}
	anssi := map[string]*anssiReq{}
	for _, f := range findings {
		for _, a := range f.Rule.References.ANSSI {
			r := anssi[a.ID]
			if r == nil {
				r = &anssiReq{level: anssiLevel(a.ID)}
				anssi[a.ID] = r
			}
			r.links = append(r.links, link{ID: f.RuleID, Relation: a.Relation})
		}
	}
	ids := make([]string, 0, len(anssi))
	for id := range anssi {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	reqs := make([]RequirementResult, 0, len(ids))
	for _, id := range ids {
		a := anssi[id]
		title := id
		for _, l := range a.links { // le titre de la première règle « exact »
			if f, ok := byRule[l.ID]; ok && l.Relation == "exact" {
				title = f.Rule.Title
				break
			}
		}
		if title == id {
			title = byRule[a.links[0].ID].Rule.Title
		}
		reqs = append(reqs, evaluate(ANSSIFramework, id, id, true, title, a.level, a.links, byRule, acc))
	}
	return reqs
}

// InterForestFramework regroupe les exigences propres à Rempart sur les
// approbations entre forêts : ce ne sont pas des points de contrôle ANSSI.
const InterForestFramework = "rempart-interforet"

// EvaluateEnterprise construit la matrice des constats d'entreprise : les
// points ANSSI cités par le catalogue, puis une exigence Rempart par constat.
func EvaluateEnterprise(findings []rules.Finding, acc *exceptions.Applied) *Matrix {
	byRule := map[string]rules.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
	}
	m := &Matrix{Frameworks: []FrameworkSummary{}, Requirements: []RequirementResult{}}
	if reqs := anssiRequirements(findings, byRule, acc); len(reqs) > 0 {
		m.add(framework{ID: ANSSIFramework, Title: anssiTitle}, reqs)
	}
	var reqs []RequirementResult
	for _, f := range findings {
		reqs = append(reqs, evaluate(InterForestFramework, f.RuleID, f.RuleID, true, f.Rule.Title,
			f.Rule.ANSSILevel, []link{{ID: f.RuleID, Relation: "exact"}}, byRule, acc))
	}
	m.add(framework{ID: InterForestFramework, Title: "Rempart, approbations entre forêts"}, reqs)
	return m
}

// anssiLevel extrait N de « vulnN_… » (0 si absent).
func anssiLevel(id string) int {
	if len(id) > 4 && strings.HasPrefix(id, "vuln") {
		if n, err := strconv.Atoi(id[4:5]); err == nil {
			return n
		}
	}
	return 0
}

func evaluate(fw, id, control string, confirmed bool, title string, level int, links []link, byRule map[string]rules.Finding, acc *exceptions.Applied) RequirementResult {
	res := RequirementResult{ID: id, Framework: fw, Control: control, Confirmed: confirmed, Title: title, Level: level, Rules: []RuleResult{}}
	var evaluated, failing, accepted, notEval, vacuous, exact int
	seen := map[string]bool{}
	for _, l := range links {
		f, ok := byRule[l.ID]
		if !ok || seen[l.ID] {
			continue // règle absente du jeu chargé (--rules-dir) : ignorée
		}
		seen[l.ID] = true
		rr := RuleResult{ID: l.ID, Relation: l.Relation, Title: f.Rule.Title, Status: f.Status, Reason: f.Reason,
			Checked: f.Checked, Failing: len(f.Matches), Sources: append([]string{}, f.Rule.Target.Requires...), Evidence: []Evidence{}}
		open := 0
		for _, mt := range f.Matches {
			ev := Evidence{Object: mt.Object, Value: FormatFields(mt.Fields), Message: strings.Join(strings.Fields(mt.Message), " ")}
			if ref, ok := acc.Lookup(f.RuleID, mt.Object); ok {
				ref := ref
				ev.Exception = &ref
				rr.Accepted++
			} else {
				open++
			}
			rr.Evidence = append(rr.Evidence, ev)
		}
		if l.Relation == "exact" {
			exact++
		}
		switch f.Status {
		case rules.StatusFail:
			evaluated++
			if open > 0 {
				failing++
			} else {
				accepted++
			}
		case rules.StatusPass:
			evaluated++
			if f.Checked == 0 {
				vacuous++
			}
		default:
			notEval++
		}
		res.Rules = append(res.Rules, rr)
	}
	total := len(res.Rules)
	res.Coverage = fmt.Sprintf("%d/%d", evaluated, total)
	res.Partial = total > 0 && exact == 0
	switch {
	case total == 0:
		res.Status = StatusNotEvaluated
	case failing > 0:
		res.Status = StatusNonCompliant
	case notEval > 0:
		res.Status = StatusNotEvaluated
	case accepted > 0:
		res.Status = StatusAccepted
	case vacuous == evaluated:
		res.Status = StatusNotApplicable
	default:
		res.Status = StatusCompliant
	}
	return res
}

// FormatFields met en forme les champs de preuve, triés : « champ=valeur ; … ».
func FormatFields(fields map[string]any) string {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+formatValue(fields[k]))
	}
	return strings.Join(parts, " ; ")
}

func formatValue(v any) string {
	var s string
	switch x := v.(type) {
	case nil:
		s = ""
	case []string:
		s = strings.Join(x, ", ")
	case []any:
		items := make([]string, len(x))
		for i, e := range x {
			items[i] = fmt.Sprint(e)
		}
		s = strings.Join(items, ", ")
	default:
		s = fmt.Sprint(x)
	}
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}
