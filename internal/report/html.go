// internal/report/html.go
//
// Rapport HTML autonome : un seul fichier, lisible hors ligne et sans aucune
// ressource externe (feuille de style et script intégrés). Il présente le
// score, les catégories, le plan d'action et, pour chaque règle, les preuves
// et le script de remédiation.
//
// Sécurité : toutes les valeurs viennent de l'annuaire audité (noms, descriptions,
// DN) ou de règles externes ; elles sont échappées par html/template selon leur
// contexte. Une politique CSP stricte, avec l'empreinte SHA-256 de la feuille de
// style et du script intégrés, interdit tout autre script, style ou chargement
// réseau : un nom d'objet piégé ne peut pas exécuter de code dans le navigateur
// de l'auditeur.
package report

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/scoring"
)

//go:embed assets/report.html.tmpl assets/forest.html.tmpl assets/report.css assets/report.js
var assets embed.FS

var (
	reportCSS  = mustAsset("assets/report.css")
	reportJS   = mustAsset("assets/report.js")
	reportTmpl = template.Must(template.New("report.html.tmpl").Funcs(htmlFuncs).ParseFS(assets, "assets/report.html.tmpl", "assets/forest.html.tmpl"))
	// reportCSP n'autorise que la feuille de style et le script intégrés (par
	// empreinte), les images en data: et les liens sortants ; tout chargement
	// réseau est refusé.
	reportCSP = "default-src 'none'; style-src '" + cspHash(reportCSS) + "'; script-src '" + cspHash(reportJS) +
		"'; img-src data:; base-uri 'none'; form-action 'none'"
)

// Sévérités dans l'ordre d'affichage.
var severities = []string{"critical", "high", "medium", "low", "info"}

var severityLabels = map[string]string{
	"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible", "info": "info",
}

var statusLabels = map[string]string{
	"fail": "En défaut", "pass": "Conforme", "not_evaluated": "Non évaluée", "error": "Erreur",
}

var htmlFuncs = template.FuncMap{
	"sevLabel":    func(s string) string { return labelOr(severityLabels, s) },
	"statusLabel": func(s string) string { return labelOr(statusLabels, s) },
	"catLabel": func(id string) string {
		for _, c := range scoring.Categories {
			if c.ID == id {
				return c.Label
			}
		}
		return id
	},
	"pct":         func(f float64) string { return fmt.Sprintf("%.0f %%", f*100) },
	"ratePct":     func(f *float64) string { return fmt.Sprintf("%.0f %%", *f*100) },
	"compClass":   func(s string) string { return "st-" + s },
	"statusClass": func(s string) string { return "st-" + s },
	"add":         func(a, b int) int { return a + b },
	"sub":         func(a, b float64) float64 { return a - b },
	"join":        strings.Join,
	"mitreURL":    mitreURL,
	// Les dates sont affichées dans le fuseau du poste qui produit le rapport.
	"fmtTime": func(t time.Time) string {
		if t.IsZero() {
			return "date inconnue"
		}
		return t.Local().Format("02/01/2006 15:04 MST")
	},
	"fmtDay": func(t time.Time) string {
		if t.IsZero() {
			return "date inconnue"
		}
		return t.Local().Format("02/01/2006")
	},
	// sevCount accorde la sévérité avec le nombre de défauts.
	"sevCount": func(s string, n int) string {
		if n > 1 && s != "info" {
			return labelOr(severityLabels, s) + "s"
		}
		return labelOr(severityLabels, s)
	},
	"fmtDate": func(t time.Time) string {
		if t.IsZero() {
			return "date inconnue"
		}
		return t.Local().Format("2006-01-02")
	},
	"fieldValue": fieldValue,
	"scoreMark":  ScoreMark,
	"gaugeOf":    func(r *Report) gaugeView { return gaugeView{Score: r.Score, Charts: r.Charts()} },
	"deref":      func(n *int) int { return *n },
	"pctWidth":   func(f *float64) string { return fmt.Sprintf("%.1f", *f*100) },
	"ruleMarkOf": RuleMarkOf,
	"reqMarkOf":  ReqMarkOf,
	"reqStatus":  ReqStatusLabel,
	"effScore":   effectiveScore,
	"sub2":       func(a, b int) int { return a - b },
	"excStatusLabel": func(s string) string {
		return labelOr(map[string]string{"active": "Active", "expired": "Expirée (ignorée)", "stale": "Périmée",
			"not_checked": "Non vérifiable", "out_of_scope": "Autre domaine"}, s)
	},
	// ruleTitle est remplacée à chaque rendu (titres du rapport courant).
	"ruleTitle": func(string) string { return "" },
}

// statEntry est un compteur de la collecte, pour un affichage trié.
type statEntry struct {
	Key   string
	Value int
}

// gaugeView est la vue de la jauge du score.
type gaugeView struct {
	Score  scoring.Result
	Charts Charts
}

// htmlData est la vue passée au gabarit.
type htmlData struct {
	R          *Report
	CSS        template.CSS
	JS         template.JS
	CSP        string
	Severities []string
	Stats      []statEntry
	// V : vue du domaine passée aux blocs partagés avec le rapport de forêt.
	V domainView
}

// domainView est la vue d'un domaine pour les blocs du gabarit (synthesis,
// plan, findings, tiering, collection). Prefix rend uniques les ancres d'un
// domaine dans le rapport de forêt.
type domainView struct {
	R          *Report
	Prefix     string
	Severities []string
	Stats      []statEntry
	// Trend : tendance depuis la baseline (nil sans --baseline : rien ne change).
	Trend *Diff
}

func newDomainView(r *Report, prefix string) domainView {
	v := domainView{R: r, Prefix: prefix, Severities: severities, Trend: r.Trend}
	for k, n := range r.Collection.Stats {
		v.Stats = append(v.Stats, statEntry{k, n})
	}
	sort.Slice(v.Stats, func(i, j int) bool { return v.Stats[i].Key < v.Stats[j].Key })
	return v
}

// templateWithTitles clone le gabarit avec la fonction ruleTitle des règles
// des rapports donnés.
func templateWithTitles(reports ...*Report) (*template.Template, error) {
	titles := map[string]string{}
	for _, r := range reports {
		for _, f := range r.Findings {
			titles[f.RuleID] = f.Title
		}
	}
	t, err := reportTmpl.Clone()
	if err != nil {
		return nil, fmt.Errorf("rapport HTML : %w", err)
	}
	t.Funcs(template.FuncMap{"ruleTitle": func(id string) string {
		if s := titles[id]; s != "" {
			return "(" + s + ")"
		}
		return ""
	}})
	return t, nil
}

// WriteHTML écrit le rapport HTML autonome.
func (r *Report) WriteHTML(w io.Writer) error {
	t, err := templateWithTitles(r)
	if err != nil {
		return err
	}
	v := newDomainView(r, "")
	data := htmlData{
		R: r, CSS: template.CSS(reportCSS), JS: template.JS(reportJS), CSP: reportCSP, Severities: severities,
		Stats: v.Stats, V: v,
	}

	// Rendu en mémoire d'abord : une erreur de gabarit ne laisse pas de fichier tronqué.
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return fmt.Errorf("rapport HTML : %w", err)
	}
	_, err = buf.WriteTo(w)
	return err
}

// WriteHTMLFile écrit le rapport HTML de façon atomique, avec les droits 0600.
func (r *Report) WriteHTMLFile(path string) error {
	return writeAtomic(path, ".rempart-report-*.html", r.WriteHTML)
}

// mitreURL construit le lien d'une technique ATT&CK (T1558.003 -> T1558/003).
func mitreURL(id string) string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(id, ".", "/") + "/"
}

// fieldValue met en forme une valeur de preuve : les listes sont jointes, les
// valeurs vides signalées.
func fieldValue(v any) string {
	if v == nil {
		return "(vide)"
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
		if rv.Len() == 0 {
			return "(aucun)"
		}
		parts := make([]string, rv.Len())
		for i := range parts {
			parts[i] = fmt.Sprint(rv.Index(i).Interface())
		}
		return strings.Join(parts, ", ")
	}
	if s, ok := v.(string); ok && s == "" {
		return "(vide)"
	}
	return fmt.Sprint(v)
}

func labelOr(m map[string]string, k string) string {
	if s, ok := m[k]; ok {
		return s
	}
	return k
}

func cspHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(h[:])
}

func mustAsset(name string) string {
	b, err := assets.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return string(b)
}
