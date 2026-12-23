// internal/enterprise/catalogue.go
//
// Rattache les constats au catalogue (rules/enterprise) : titre et gravité,
// exceptions, matrice de conformité, puis borne le nombre de chemins détaillés.
package enterprise

import (
	"fmt"
	"slices"
	"time"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
)

func (r *Report) catalogue(in []ForestInput, set *exceptions.Set, now time.Time) error {
	cat, err := rules.LoadEnterprise()
	if err != nil {
		return err
	}
	byID := map[string]*rules.Rule{}
	for _, c := range cat {
		byID[c.ID] = c
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		f.Title = byID[f.ID].Title
		if f.Severity == "" { // sinon : gravité abaissée (chemin conditionnel)
			f.Severity = byID[f.ID].Severity
		}
	}

	results := r.ruleResults(in, cat)
	var acc *exceptions.Applied
	if set != nil {
		acc = set.Apply("", results, now, false)
		r.Exceptions = acc.Items
		r.Warnings = append(r.Warnings, acc.Warnings...)
	}
	for i := range r.Findings {
		f := &r.Findings[i]
		for _, o := range f.Objects {
			if ref, ok := acc.Lookup(f.ID, o); ok {
				f.Accepted = append(f.Accepted, Acceptance{Object: o, Ref: ref})
			}
		}
	}
	r.Compliance = compliance.EvaluateEnterprise(results, acc)

	r.sortFindings()
	r.capPaths(in)
	return nil
}

// ruleResults présente les constats comme des résultats de règles, forme
// attendue par les exceptions et la matrice.
func (r *Report) ruleResults(in []ForestInput, cat []*rules.Rule) []rules.Finding {
	audited := 0
	for _, l := range r.Links {
		if l.ToForest != "" {
			audited++
		}
	}
	// Sans les DACL, l'absence de chemin ne prouve rien.
	withoutACL := ""
	for _, f := range in {
		for _, d := range f.Domains {
			if !slices.Contains(d.Snap.Meta.Sources, model.SourceLDAPSD) {
				withoutACL = d.Snap.Domain.DNSName
			}
		}
	}
	out := make([]rules.Finding, 0, len(cat))
	for _, c := range cat {
		res := rules.Finding{Rule: c, RuleID: c.ID, Status: rules.StatusPass, Checked: audited}
		if c.ID == "RMP-ENT-001" {
			res.Checked = len(r.Links)
		}
		for _, f := range r.Findings {
			if f.ID != c.ID {
				continue
			}
			for _, o := range f.Objects {
				res.Matches = append(res.Matches, rules.Match{Object: o, Tier0: true, Fields: map[string]any{}, Message: f.Message})
			}
		}
		switch {
		case len(res.Matches) > 0:
			res.Status = rules.StatusFail
			res.Checked = max(res.Checked, len(res.Matches))
		case audited > 0 && withoutACL != "" && (c.ID == "RMP-ENT-004" || c.ID == "RMP-ENT-005"):
			res.Status = rules.StatusNotEvaluated
			res.Reason = "DACL non collectées pour " + withoutACL
		}
		out = append(out, res)
	}
	return out
}

// capPaths ne détaille que maxCrossPaths chemins ouverts par couple de forêts ;
// les chemins acceptés restent tous listés.
func (r *Report) capPaths(in []ForestInput) {
	count := map[[2]int]int{}
	r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool {
		if f.ID != "RMP-ENT-004" || !f.Open() {
			return false
		}
		count[f.pair]++
		if count[f.pair] == maxCrossPaths+1 {
			r.Warnings = append(r.Warnings, fmt.Sprintf("chemins de %s vers %s : plus de %d, les suivants ne sont pas détaillés (voir la matrice)",
				in[f.pair[0]].Root, in[f.pair[1]].Root, maxCrossPaths))
		}
		return count[f.pair] > maxCrossPaths
	})
}
