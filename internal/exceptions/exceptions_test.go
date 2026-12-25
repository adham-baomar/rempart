// internal/exceptions/exceptions_test.go
package exceptions

import (
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/rules"
)

var (
	now   = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	known = map[string]bool{"RMP-PRIV-004": true, "RMP-KRB-001": true}
)

const valid = `
version: 1
exceptions:
  - id: EXC-001
    rule: RMP-PRIV-004
    objects: [svc-backup, "SRV-OLD"]
    justification: Application héritée, remplacement planifié.
    approved_by: RSSI
    approved_on: 2026-12-01
    expires: 2027-06-01
`

func finding(rule, status string, objs ...string) rules.Finding {
	f := rules.Finding{RuleID: rule, Status: status, Rule: &rules.Rule{ID: rule}}
	for _, o := range objs {
		f.Matches = append(f.Matches, rules.Match{Object: o})
	}
	return f
}

func TestParseValid(t *testing.T) {
	s, err := Parse([]byte(valid), known, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Items) != 1 || s.Items[0].ApprovedOn != "2026-12-01" || len(s.Items[0].Objects) != 2 {
		t.Fatalf("lu : %+v", s.Items)
	}
}

func TestParseRejects(t *testing.T) {
	mod := func(old, new string) string { return strings.Replace(valid, old, new, 1) }
	cases := map[string]struct{ doc, want string }{
		"version absente":         {strings.Replace(valid, "version: 1\n", "", 1), "version: 1"},
		"mauvaise version":        {strings.Replace(valid, "version: 1", "version: 2", 1), "version"},
		"champ inconnu":           {mod("rule:", "regle:"), "YAML invalide"},
		"sans objets":             {mod("objects: [svc-backup, \"SRV-OLD\"]", "objects: []"), "règle entière"},
		"joker":                   {mod("svc-backup", "svc-*"), "jokers"},
		"sans justification":      {mod("justification: Application héritée, remplacement planifié.", "justification: ''"), "justification obligatoire"},
		"sans approbateur":        {mod("approved_by: RSSI", "approved_by: ''"), "approved_by obligatoire"},
		"sans date":               {mod("    approved_on: 2026-12-01\n", ""), "approved_on"},
		"sans échéance":           {mod("expires: 2027-06-01", ""), "expires"},
		"date invalide":           {mod("2027-06-01", "01/06/2027"), "AAAA-MM-JJ"},
		"échéance avant":          {mod("2027-06-01", "2026-11-01"), "doit suivre"},
		"échéance trop lointaine": {mod("2027-06-01", "2027-12-02"), "dépasse 12 mois"},
		"approuvée dans le futur": {strings.NewReplacer("2026-12-01", "2027-03-01", "2027-06-01", "2027-09-01").Replace(valid), "futur"},
		"règle inconnue":          {mod("RMP-PRIV-004", "RMP-PRIV-999"), "inconnue"},
		"id invalide":             {mod("EXC-001", "EXC 001"), "id invalide"},
		"vide":                    {"version: 1\nexceptions: []\n", "aucune exception"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc), known, now)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("erreur %v, attendu %q", err, c.want)
			}
		})
	}
}

func TestParseTwelveMonthsBoundary(t *testing.T) {
	ok := strings.Replace(valid, "2027-06-01", "2027-12-01", 1) // exactement 12 mois
	if _, err := Parse([]byte(ok), known, now); err != nil {
		t.Fatalf("12 mois pile refusés : %v", err)
	}
}

func TestParseDuplicateID(t *testing.T) {
	doc := valid + strings.TrimPrefix(valid, "\nversion: 1\nexceptions:\n")
	if _, err := Parse([]byte(doc), known, now); err == nil || !strings.Contains(err.Error(), "en double") {
		t.Fatalf("id en double accepté : %v", err)
	}
}

func TestExpiredUnknownRuleIsNotAnError(t *testing.T) {
	doc := strings.NewReplacer("RMP-PRIV-004", "RMP-PRIV-999", "2026-12-01", "2025-12-01", "2027-06-01", "2026-06-01").Replace(valid)
	s, err := Parse([]byte(doc), known, now)
	if err != nil {
		t.Fatal(err)
	}
	a := s.Apply("corp.test", nil, now, false)
	if a.Items[0].Status != StatusExpired || a.Count() != 0 {
		t.Fatalf("état %+v", a.Items[0])
	}
}

func TestApply(t *testing.T) {
	s, _ := Parse([]byte(valid), known, now)
	fs := []rules.Finding{finding("RMP-PRIV-004", rules.StatusFail, "SVC-Backup", "nouveau-compte")}
	a := s.Apply("corp.test", fs, now, false)
	it := a.Items[0]
	if it.Status != StatusActive || len(it.Matched) != 1 || len(it.Unmatched) != 1 || it.Unmatched[0] != "SRV-OLD" {
		t.Fatalf("%+v", it)
	}
	if _, ok := a.Lookup("RMP-PRIV-004", "svc-backup"); !ok {
		t.Error("objet nommé non accepté (casse ignorée attendue)")
	}
	if _, ok := a.Lookup("RMP-PRIV-004", "nouveau-compte"); ok {
		t.Error("un nouvel objet en défaut ne doit pas être accepté")
	}
	if _, ok := a.Lookup("RMP-KRB-001", "svc-backup"); ok {
		t.Error("l'exception ne vaut que pour sa règle")
	}
	if a.Count() != 1 || !hasWarning(a, "SRV-OLD") {
		t.Errorf("avertissements %v", a.Warnings)
	}
}

func TestApplyStaleExpiredAndSoon(t *testing.T) {
	s, _ := Parse([]byte(valid), known, now)
	// plus aucun objet en défaut : périmée
	a := s.Apply("corp.test", []rules.Finding{finding("RMP-PRIV-004", rules.StatusPass)}, now, false)
	if a.Items[0].Status != StatusStale || !hasWarning(a, "périmée") || a.Count() != 0 {
		t.Fatalf("%+v %v", a.Items[0], a.Warnings)
	}
	fs := []rules.Finding{finding("RMP-PRIV-004", rules.StatusFail, "svc-backup", "SRV-OLD")}
	// expirée : ignorée, signalée
	a = s.Apply("corp.test", fs, time.Date(2027, 6, 2, 0, 0, 0, 0, time.UTC), false)
	if a.Items[0].Status != StatusExpired || a.Count() != 0 || !hasWarning(a, "expirée") {
		t.Fatalf("%+v %v", a.Items[0], a.Warnings)
	}
	// le jour de l'échéance, elle compte encore
	a = s.Apply("corp.test", fs, time.Date(2027, 6, 1, 23, 0, 0, 0, time.UTC), false)
	if a.Items[0].Status != StatusActive || !hasWarning(a, "expire dans 0 jour") {
		t.Fatalf("%+v %v", a.Items[0], a.Warnings)
	}
	// règle non évaluée : non vérifiable
	a = s.Apply("corp.test", []rules.Finding{finding("RMP-PRIV-004", rules.StatusNotEvaluated)}, now, false)
	if a.Items[0].Status != StatusNotChecked || a.Count() != 0 {
		t.Fatalf("%+v", a.Items[0])
	}
}

// Un objet non lu n'est pas « plus en défaut » : ni périmé, ni à retirer.
func TestApplyUnread(t *testing.T) {
	s, _ := Parse([]byte(valid), known, now)
	f := finding("RMP-PRIV-004", rules.StatusFail, "autre")
	f.Unread = []string{"svc-backup", "SRV-OLD"}
	a := s.Apply("corp.test", []rules.Finding{f}, now, false)
	if a.Items[0].Status != StatusNotChecked || hasWarning(a, "périmée") {
		t.Fatalf("%+v %v", a.Items[0], a.Warnings)
	}
	f = finding("RMP-PRIV-004", rules.StatusFail, "svc-backup")
	f.Unread = []string{"SRV-OLD"}
	a = s.Apply("corp.test", []rules.Finding{f}, now, false)
	if a.Items[0].Status != StatusActive || hasWarning(a, "plus en défaut") {
		t.Fatalf("%+v %v", a.Items[0], a.Warnings)
	}
}

func TestApplyDomainScope(t *testing.T) {
	doc := strings.Replace(valid, "    rule:", "    domain: autre.test\n    rule:", 1)
	s, err := Parse([]byte(doc), known, now)
	if err != nil {
		t.Fatal(err)
	}
	a := s.Apply("corp.test", []rules.Finding{finding("RMP-PRIV-004", rules.StatusFail, "svc-backup")}, now, false)
	if a.Items[0].Status != StatusOutOfScope || a.Count() != 0 || len(a.Warnings) != 0 {
		t.Fatalf("%+v %v", a.Items[0], a.Warnings)
	}
	if w := s.ForestWarnings([]string{"corp.test"}, []*Applied{a}); len(w) != 1 || !strings.Contains(w[0], "autre.test") {
		t.Fatalf("avertissements de forêt : %v", w)
	}
}

func TestForestWarnings(t *testing.T) {
	s, _ := Parse([]byte(valid), known, now)
	hit := s.Apply("a.test", []rules.Finding{finding("RMP-PRIV-004", rules.StatusFail, "svc-backup")}, now, true)
	miss := s.Apply("b.test", []rules.Finding{finding("RMP-PRIV-004", rules.StatusPass)}, now, true)
	if len(miss.Warnings) != 0 {
		t.Errorf("pas d'avertissement par domaine en forêt : %v", miss.Warnings)
	}
	if w := s.ForestWarnings([]string{"a.test", "b.test"}, []*Applied{hit, miss}); len(w) != 0 {
		t.Errorf("acceptée dans un domaine : %v", w)
	}
	miss2 := s.Apply("a.test", []rules.Finding{finding("RMP-PRIV-004", rules.StatusPass)}, now, true)
	if w := s.ForestWarnings([]string{"a.test", "b.test"}, []*Applied{miss2, miss}); len(w) != 1 || !strings.Contains(w[0], "périmée") {
		t.Errorf("attendu périmée : %v", w)
	}
}

func hasWarning(a *Applied, sub string) bool {
	for _, w := range a.Warnings {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

// L'exemple de la documentation doit rester valide.
func TestDocExample(t *testing.T) {
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	k := map[string]bool{}
	for _, r := range loaded {
		k[r.ID] = true
	}
	if _, err := Load("../../docs/exceptions.example.yaml", k, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
}
