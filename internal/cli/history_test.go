// internal/cli/history_test.go
package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/report"
)

func TestHistory(t *testing.T) {
	dir := t.TempDir()
	write := func(name, domain string, day int) string {
		r := &report.Report{ReportVersion: report.ReportVersion,
			Domain:     report.Domain{DNSName: domain},
			Collection: report.Collection{StartedAt: time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC)}}
		p := filepath.Join(dir, name)
		if err := r.WriteFile(p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("a.json", "corp.test", 1)
	other := write("b.json", "autre.test", 2)
	if err := os.WriteFile(filepath.Join(dir, "c.json"), []byte(`{"x":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cur := &report.Report{Domain: report.Domain{DNSName: "corp.test"},
		Collection: report.Collection{StartedAt: time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)}}

	var warn bytes.Buffer
	files, err := loadHistory([]string{dir}, &warn)
	if err != nil {
		t.Fatal(err)
	}
	if err := attachHistory(cur, files, &warn); err != nil {
		t.Fatal(err)
	}
	if len(cur.History) != 1 || !strings.Contains(warn.String(), "1 fichier(s)") || !strings.Contains(warn.String(), "autre domaine") {
		t.Errorf("%d point(s), %q", len(cur.History), warn.String())
	}

	files, err = loadHistory([]string{other}, &warn)
	if err != nil {
		t.Fatal(err)
	}
	if err := attachHistory(cur, files, &warn); err == nil {
		t.Error("un rapport d'un autre domaine nommé explicitement doit être refusé")
	}
	if _, err := loadHistory([]string{filepath.Join(dir, "absent")}, &warn); err == nil {
		t.Error("chemin absent accepté")
	}
}
