// internal/app/app_test.go

package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/adham-baomar/rempart/internal/rules"
)

func isInput(err error) bool {
	var ie *InputError
	return errors.As(err, &ie)
}

// Ce que l'interface devra montrer à côté d'un champ est une InputError.
func TestPrepareErreursDeSaisie(t *testing.T) {
	for name, c := range map[string]Config{
		"règles absentes":          {RulesDir: filepath.Join(t.TempDir(), "absent")},
		"signataires sans fichier": {ExceptionSigners: "cle.pub"},
		"exceptions absentes":      {Exceptions: filepath.Join(t.TempDir(), "absent.yaml")},
		"table sans signataires":   {PatchTable: "table.json"},
	} {
		if _, err := Prepare(c, nil); !isInput(err) {
			t.Errorf("%s : erreur %v, InputError attendue", name, err)
		}
	}
}

func TestPrepareSansOption(t *testing.T) {
	s, err := Prepare(Config{EmergencyAccounts: []string{"brk"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rules) == 0 || s.Engine == nil || s.Provenance == nil || s.Exceptions != nil {
		t.Fatalf("session incomplète : %+v", s)
	}
	if len(s.Options.EmergencyAccounts) != 1 || len(s.Provenance.EmergencyAccounts) != 1 {
		t.Error("compte de secours non transmis")
	}
}

func TestSortFindings(t *testing.T) {
	f := func(id, status, severity string) rules.Finding {
		return rules.Finding{RuleID: id, Status: status, Rule: &rules.Rule{ID: id, Severity: severity}}
	}
	fs := []rules.Finding{
		f("d", rules.StatusPass, "critical"),
		f("c", rules.StatusFail, "low"),
		f("b", rules.StatusNotEvaluated, "high"),
		f("a", rules.StatusFail, "critical"),
	}
	SortFindings(fs)
	got := ""
	for _, x := range fs {
		got += x.RuleID
	}
	if got != "acbd" {
		t.Errorf("ordre %q, attendu acbd", got)
	}
}

func TestOpenerIllisible(t *testing.T) {
	o := &Opener{}
	if _, err := o.Open(filepath.Join(t.TempDir(), "absent.json")); !isInput(err) {
		t.Errorf("fichier absent : %v", err)
	}
	bad := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Open(bad); err == nil || len(o.Read) != 0 {
		t.Errorf("JSON abîmé accepté : %v, %d fichier(s) notés", err, len(o.Read))
	}
}

func TestDriftSignatureExigee(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "cle.pub")
	_, err := Drift(&Opener{}, DriftRequest{Reference: "a.json", Current: "b.json", Signers: missing})
	if !isInput(err) {
		t.Errorf("clé absente : %v", err)
	}
}
