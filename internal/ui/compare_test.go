// internal/ui/compare_test.go

package ui

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestComparer(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}
	data, err := os.ReadFile(filepath.Join(s.Dir(), "snap.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), "avant.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, body, _ := do(t, c, "POST", base+"/api/compare", `{"reference":"avant.json","current":"snap.json"}`, post)
	var res compareResult
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil || res.Drift == nil || res.Rules == nil {
		t.Fatalf("comparaison : %d %s", code, body)
	}
	if len(res.Drift.Changes) != 0 || res.Rules.ScoreDelta != 0 {
		t.Errorf("deux fichiers identiques : %d changement(s), écart %v", len(res.Drift.Changes), res.Rules.ScoreDelta)
	}
	if code, _, _ := do(t, c, "POST", base+"/api/compare", `{"reference":"../x.json","current":"snap.json"}`, post); code != 400 {
		t.Errorf("chemin hors dossier : %d", code)
	}
}

func TestSimuler(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}
	code, body, _ := do(t, c, "POST", base+"/api/suggest", `{"file":"snap.json"}`, post)
	var res simulateResult
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil || res.Plan == nil {
		t.Fatalf("plan : %d %s", code, body)
	}
	for _, bad := range []string{
		`{"file":"snap.json","changes":[]}`,
		`{"file":"snap.json","changes":[{"kind":"remove_member","source":"","target":"x"}]}`,
		`{"file":"snap.json","changes":[{"kind":"effacer","source":"a","target":"b"}]}`,
		`{"file":"snap.json","changes":[{"kind":"remove_member","source":"inconnu","target":"inconnu"}]}`,
	} {
		if code, body, _ := do(t, c, "POST", base+"/api/simulate", bad, post); code != 400 {
			t.Errorf("%s : %d %s", bad, code, body)
		}
	}
}

// La vue Direction d'une forêt calcule aussi l'exposition de chaque domaine.
func TestVueDirectionForet(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	f, err := os.Open(filepath.Join(s.Dir(), "snap.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in, err := model.ReadInput(f)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := in.Select("")
	if err != nil {
		t.Fatal(err)
	}
	bundle := &model.ForestBundle{
		Forest:  model.Forest{RootDomain: "lab.test", Domains: []model.ForestDomain{{DNSName: "lab.test", Root: true}}},
		Domains: []*model.Snapshot{snap},
	}
	var buf bytes.Buffer
	if err := bundle.WriteJSON(&buf, false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir(), "foret.json"), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}
	code, body, _ := do(t, c, "POST", base+"/api/analyze", `{"file":"foret.json"}`, post)
	var sum summary
	if code != 200 || json.Unmarshal([]byte(body), &sum) != nil || !sum.Forest || len(sum.Views) != 1 {
		t.Fatalf("forêt : %d %s", code, body)
	}
	if sum.Views[0].Direction.Exposed == nil {
		t.Error("exposition non calculée pour la forêt")
	}
}
