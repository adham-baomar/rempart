// internal/cli/simulate_test.go
package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	if after, _ := os.ReadFile(snap); string(after) != string(data) {
		t.Error("le snapshot a été modifié")
	}
}
