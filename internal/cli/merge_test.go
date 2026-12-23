// internal/cli/merge_test.go
package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func writeSnap(t *testing.T, dir, name string, s *model.Snapshot) string {
	t.Helper()
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := s.WriteJSON(f, false); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMergeTwoForests(t *testing.T) {
	dir := t.TempDir()
	a := writeSnap(t, dir, "a.json", &model.Snapshot{
		Domain: model.Domain{DNSName: "a.test", SID: winsec.MustParseSIDString("S-1-5-21-1-1-1")},
		Trusts: []model.Trust{{Partner: "b.test", Direction: model.TrustDirectionOutbound, Attributes: model.TrustForestTransitive}, {Partner: "ghost.test", Direction: model.TrustDirectionOutbound, Attributes: model.TrustForestTransitive}},
	})
	b := writeSnap(t, dir, "b.json", &model.Snapshot{Domain: model.Domain{DNSName: "b.test", SID: winsec.MustParseSIDString("S-1-5-21-2-2-2")}})
	rep, html := filepath.Join(dir, "e.json"), filepath.Join(dir, "e.html")

	var out, errb bytes.Buffer
	code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, []string{"merge", a, b, "-o", rep, "--html", html})
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errb.String())
	}
	for _, want := range []string{"2 forêt(s)", "a.test → ghost.test", "a.test → b.test", "RMP-ENT-001"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("sortie sans %q :\n%s", want, out.String())
		}
	}
	for _, p := range []string{rep, html} {
		st, err := os.Stat(p)
		if err != nil || st.Size() == 0 {
			t.Errorf("%s non écrit : %v", p, err)
		}
	}

	out.Reset()
	if code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, []string{"merge", a, a}); code == ExitOK {
		t.Error("forêt en double acceptée")
	}
	if code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, []string{"merge"}); code == ExitOK {
		t.Error("merge sans fichier accepté")
	}
}
