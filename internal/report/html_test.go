// internal/report/html_test.go
package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/adham-baomar/rempart/internal/rules"
)

func renderHTML(t *testing.T, rep *Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := rep.WriteHTML(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestHTMLContent(t *testing.T) {
	out := renderHTML(t, sample(t))
	for _, want := range []string{
		"<!DOCTYPE html>", `<html lang="fr">`, "Audit Active Directory : corp.test",
		`id="RMP-KRB-001"`, `data-status="fail"`, "En défaut", "critique", "Tier 0", "svc_sql : 1 SPN",
		"vuln1_spn_priv", `href="https://attack.mitre.org/techniques/T1558/003/"`,
		"Pour atteindre le niveau 2", `href="#RMP-KRB-001"`, "Score indicatif",
		"source(s) non collectée(s) : ldap_adcs", "Non évaluée", "Set-ADUser", "Copier",
		"Tiering détecté", "OU=T1,OU=ADMIN,DC=corp,DC=test : 3 UO, 1 ordinateur(s)", "GPO liées : T1 Servers Policy",
		"Autorités (Tier 0)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML sans %q", want)
		}
	}
	// Aucune ressource externe : ni src, ni feuille de style liée.
	if regexp.MustCompile(`(?i)<(script|img|iframe)[^>]+src=|<link[^>]+stylesheet`).MatchString(out) {
		t.Error("le rapport charge une ressource externe")
	}
	// Seules les règles en défaut affichent un script de remédiation.
	if strings.Count(out, `class="copy"`) != 1 {
		t.Errorf("%d boutons Copier, 1 attendu", strings.Count(out, `class="copy"`))
	}
}

// Le HTML doit se décoder sans erreur et la CSP doit autoriser exactement la
// feuille de style et le script intégrés.
func TestHTMLCSPHashes(t *testing.T) {
	out := renderHTML(t, sample(t))
	doc, err := html.Parse(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	var csp, style, script string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "meta":
				var equiv, content string
				for _, a := range n.Attr {
					switch a.Key {
					case "http-equiv":
						equiv = a.Val
					case "content":
						content = a.Val
					}
				}
				if equiv == "Content-Security-Policy" {
					csp = content
				}
			case "style":
				style = n.FirstChild.Data
			case "script":
				script = n.FirstChild.Data
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	hash := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	if style == "" || script == "" {
		t.Fatal("style ou script intégré absent")
	}
	for _, want := range []string{"default-src 'none'", "style-src " + hash(style), "script-src " + hash(script), "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q sans %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Error("CSP avec unsafe-inline")
	}
}

// Les valeurs issues de l'annuaire ou de règles externes sont échappées.
func TestHTMLEscaping(t *testing.T) {
	rep := sample(t)
	evil := `<script>alert(1)</script>"><img src=x onerror=alert(2)>`
	rep.Domain.DNSName = evil
	rep.Findings[0].Matches = []rules.Match{{Object: evil, Message: evil, Fields: map[string]any{"description": evil}}}
	rep.Findings[0].References.Links = []string{"javascript:alert(3)"}
	rep.Findings[0].Remediation.PowerShell = "</code></pre>" + evil
	out := renderHTML(t, rep)
	if strings.Contains(out, "<script>alert") || strings.Contains(out, "<img src=x") || strings.Contains(out, `href="javascript:`) {
		t.Fatal("valeur non échappée dans le HTML")
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("valeur échappée attendue")
	}
	if strings.Count(out, "<script>") != 1 {
		t.Errorf("%d balises script, 1 attendue", strings.Count(out, "<script>"))
	}
}

func TestHTMLNoFailures(t *testing.T) {
	rep := sample(t)
	rep.Findings[0].Status, rep.Findings[0].Matches = rules.StatusPass, []rules.Match{}
	rep.Score.Blocking, rep.Score.QuickWins = nil, nil
	out := renderHTML(t, rep)
	if strings.Contains(out, "Plan d'action") || strings.Contains(out, " open>") {
		t.Error("aucun plan d'action ni constat déplié attendu sans défaut")
	}
}

func TestWriteHTMLFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rapport.html")
	if err := sample(t).WriteHTMLFile(path); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("droits %v, 0600 attendus", st.Mode().Perm())
	}
	if err := sample(t).WriteHTMLFile(filepath.Join(t.TempDir(), "absent", "r.html")); err == nil {
		t.Error("erreur attendue pour un répertoire absent")
	}
}
