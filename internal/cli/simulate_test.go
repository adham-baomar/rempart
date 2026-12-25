// internal/cli/simulate_test.go
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestSimulateCommand(t *testing.T) {
	dom := winsec.MustParseSIDString("S-1-5-21-1-2-3")
	principal := func(name string, rid uint32) model.Principal {
		return model.Principal{Object: model.Object{DN: "CN=" + name + ",DC=corp,DC=test", Name: name},
			SID: dom.WithRID(rid), SAMAccountName: name}
	}
	data, err := json.Marshal(model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta:          model.Meta{StartedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)},
		Domain:        model.Domain{DNSName: "corp.test", SID: dom},
		Users: []model.User{{Principal: principal("bob", 1001),
			Account: model.Account{Enabled: true, PrimaryGroupID: 513}}},
		Groups: []model.Group{{Principal: principal("Domain Admins", 512), Members: []string{"CN=bob,DC=corp,DC=test"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(t.TempDir(), "snap.json")
	if err := os.WriteFile(snap, data, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{},
		{"--remove-ace", "sans-cible"},
		{"--remove-member", "inconnu>Domain Admins"},
		{"--format", "xml", "--remove-member", "bob>Domain Admins"},
	} {
		if code, _, _ := runApp(t, append([]string{"simulate", snap}, args...)...); code != ExitUsage {
			t.Errorf("%v : code %d", args, code)
		}
	}
	code, out, errOut := runApp(t, "simulate", snap, "--suggest", "3")
	if code != ExitOK || !strings.Contains(out, "Aucune coupure à proposer") {
		t.Fatalf("suggest : %d %s %s", code, out, errOut)
	}
	if code, _, _ := runApp(t, "simulate", snap, "--suggest", "99"); code != ExitUsage {
		t.Errorf("--suggest 99 : code %d", code)
	}
	code, out, errOut = runApp(t, "simulate", snap, "--remove-member", "bob>Domain Admins")
	if code != ExitOK || !strings.Contains(out, "Rien n'est modifié") || !strings.Contains(out, "Comptes qui quittent le Tier 0 : bob") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	code, out, _ = runApp(t, "simulate", snap, "--remove-member", "bob>Domain Admins", "--format", "json")
	if code != ExitOK || !json.Valid([]byte(out)) {
		t.Fatalf("json : %d %s", code, out)
	}
	if code, _, _ := runApp(t, "export", snap); code != ExitUsage {
		t.Errorf("export sans sortie : code %d", code)
	}
	exp := t.TempDir()
	code, out, errOut = runApp(t, "export", snap, "--pester", filepath.Join(exp, "c.Tests.ps1"), "--sigma", filepath.Join(exp, "sigma"))
	if code != ExitOK || !strings.Contains(out, "0 chemin(s) vers le Tier 0") {
		t.Fatalf("export : %d %s %s", code, out, errOut)
	}
	// La synthèse COMEX (et ses coupures) ne change pas le rapport JSON.
	dir := filepath.Dir(snap)
	read := func(name string) map[string]any {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "generated_at")
		return m
	}
	if code, _, errOut = runApp(t, "analyze", snap, "-o", filepath.Join(dir, "a.json")); code != ExitOK {
		t.Fatal(errOut)
	}
	if code, _, errOut = runApp(t, "analyze", snap, "-o", filepath.Join(dir, "b.json"), "--html", filepath.Join(dir, "b.html")); code != ExitOK {
		t.Fatal(errOut)
	}
	if a, b := read("a.json"), read("b.json"); !reflect.DeepEqual(a, b) {
		t.Error("le rapport JSON change avec --html")
	}
	html, err := os.ReadFile(filepath.Join(dir, "b.html"))
	if err != nil || !strings.Contains(string(html), "Synthèse pour la direction") {
		t.Errorf("synthèse absente : %v", err)
	}
	if after, _ := os.ReadFile(snap); string(after) != string(data) {
		t.Error("le snapshot a été modifié")
	}
}
