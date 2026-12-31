// internal/ui/ui_test.go

package ui

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// snapshot est le plus petit snapshot analysable.
const snapshot = `{"schema_version":1,"meta":{"tool":"rempart","started_at":"2026-12-31T00:00:00Z","finished_at":"2026-12-31T00:00:01Z"},
"domain":{"dns_name":"lab.test","netbios_name":"LAB","sid":"S-1-5-21-1-2-3","dn":"DC=lab,DC=test"}}`

func start(t *testing.T) (*Server, *http.Client, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "snap.json"), []byte(snapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Dir: dir, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	jar, _ := cookiejar.New(nil)
	return s, &http.Client{Jar: jar, Timeout: 30 * time.Second}, "http://" + s.host
}

func do(t *testing.T, c *http.Client, method, target, body string, header map[string]string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data), res.Header
}

func login(t *testing.T, s *Server, c *http.Client) {
	t.Helper()
	if code, body, _ := do(t, c, "GET", s.URL(), "", nil); code != 200 || !strings.Contains(body, "app.js") {
		t.Fatalf("ouverture : %d %s", code, body)
	}
}

func TestEcouteLocale(t *testing.T) {
	s, _, _ := start(t)
	if !strings.HasPrefix(s.listener.Addr().String(), "127.0.0.1:") {
		t.Fatalf("écoute sur %s", s.listener.Addr())
	}
}

func TestProtections(t *testing.T) {
	s, c, base := start(t)
	first := s.URL()
	if code, _, _ := do(t, c, "GET", base+"/api/files", "", nil); code != 403 {
		t.Errorf("sans cookie : %d", code)
	}
	if code, _, _ := do(t, c, "GET", base+"/?t=faux", "", nil); code != 403 {
		t.Errorf("mauvais jeton : %d", code)
	}
	login(t, s, c)
	other := &http.Client{}
	if code, _, _ := do(t, other, "GET", first, "", nil); code != 403 {
		t.Errorf("jeton rejoué : %d", code)
	}
	code, _, h := do(t, c, "GET", base+"/", "", nil)
	if code != 200 || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("page : %d %q", code, h.Get("Content-Security-Policy"))
	}
	if code, _, _ := do(t, c, "GET", base+"/api/files", "", map[string]string{"Host": "attaquant.example"}); code != 421 {
		t.Errorf("Host étranger : %d", code)
	}
	if code, _, _ := do(t, c, "GET", base+"/api/files", "", map[string]string{"Sec-Fetch-Site": "cross-site"}); code != 403 {
		t.Errorf("Sec-Fetch-Site : %d", code)
	}
	body := `{"file":"snap.json","domain":"","exceptions":"","emergency":""}`
	for name, header := range map[string]map[string]string{
		"sans Origin":     {"Content-Type": "application/json"},
		"Origin étranger": {"Content-Type": "application/json", "Origin": "http://attaquant.example"},
	} {
		if code, _, _ := do(t, c, "POST", base+"/api/analyze", body, header); code != 403 {
			t.Errorf("%s : %d", name, code)
		}
	}
	if code, _, _ := do(t, c, "POST", base+"/api/analyze", body, map[string]string{"Origin": base, "Content-Type": "text/plain"}); code != 400 {
		t.Errorf("type de contenu : %d", code)
	}
}

func TestFichiersHorsDossier(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	link := filepath.Join(s.Dir(), "lien.json")
	symlinked := os.Symlink(filepath.Join(s.Dir(), "snap.json"), link) == nil
	names := []string{"../snap.json", "/etc/passwd", `..\snap.json`, "C:snap.json", "..", ""}
	if symlinked {
		names = append(names, "lien.json")
	}
	for _, name := range names {
		b, _ := json.Marshal(analyzeRequest{File: name})
		code, body, _ := do(t, c, "POST", base+"/api/analyze", string(b), map[string]string{"Origin": base, "Content-Type": "application/json"})
		if code != 400 {
			t.Errorf("%q : %d %s", name, code, body)
		}
	}
}

func TestAnalyseRapportEtExports(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}
	code, body, _ := do(t, c, "POST", base+"/api/analyze", `{"file":"snap.json"}`, post)
	if code != 200 {
		t.Fatalf("analyse : %d %s", code, body)
	}
	var sum summary
	if err := json.Unmarshal([]byte(body), &sum); err != nil || sum.Scope != "lab.test" || sum.ID == "" {
		t.Fatalf("résumé : %v %s", err, body)
	}
	if len(sum.Views) != 1 || len(sum.Views[0].Categories) == 0 || len(sum.Views[0].Findings) != sum.Counts["fail"] {
		t.Errorf("tableau de bord : %d vue(s)", len(sum.Views))
	}
	if d := sum.Views[0].Direction; d.Exposed == nil || len(d.Frameworks) == 0 || len(d.Phases) != 3 {
		t.Errorf("vue Direction : %+v", d)
	}
	code, html, h := do(t, c, "GET", base+"/report/"+url.PathEscape(sum.ID), "", nil)
	if code != 200 || !strings.Contains(html, "lab.test") || h.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("rapport : %d", code)
	}
	if code, _, _ := do(t, c, "GET", base+"/report/inconnu", "", nil); code != 404 {
		t.Errorf("rapport inconnu : %d", code)
	}
	for _, format := range []string{"html", "json", "csv", "matrix", "sarif"} {
		code, body, _ := do(t, c, "POST", base+"/api/export", `{"id":"`+sum.ID+`","format":"`+format+`"}`, post)
		var out map[string]string
		_ = json.Unmarshal([]byte(body), &out)
		if code != 200 {
			t.Fatalf("export %s : %d %s", format, code, body)
		}
		if st, err := os.Stat(filepath.Join(s.Dir(), out["file"])); err != nil || st.Size() == 0 {
			t.Errorf("export %s : fichier %q vide ou absent", format, out["file"])
		}
	}
	// Un rapport exporté n'est pas proposé comme snapshot.
	_, body, _ = do(t, c, "GET", base+"/api/files", "", nil)
	if strings.Contains(body, reportPrefix) {
		t.Errorf("rapport listé comme snapshot : %s", body)
	}
	if code, _, _ := do(t, c, "POST", base+"/api/export", `{"id":"`+sum.ID+`","format":"exe"}`, post); code != 400 {
		t.Errorf("format inconnu : %d", code)
	}
}

func TestArretParInactivite(t *testing.T) {
	s, err := New(Options{Dir: t.TempDir(), IdleTimeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveur toujours actif")
	}
}
