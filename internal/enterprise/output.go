// internal/enterprise/output.go
//
// Sorties du rapport d'entreprise : JSON, HTML autonome (sans ressource
// externe) et texte. Les fichiers sont écrits de façon atomique, en 0600.
package enterprise

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/adham-baomar/rempart/internal/fsutil"
)

// WriteJSON écrit le rapport en JSON indenté.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

var htmlTmpl = template.Must(template.New("e").Funcs(template.FuncMap{
	"pts": func(f float64) string { return fmt.Sprintf("%.0f", f) },
}).Parse(`<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><title>Rempart : rapport d'entreprise</title>
<style>body{font:14px system-ui,sans-serif;margin:2rem;max-width:62rem;color:#1b1f23}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}th,td{border:1px solid #d0d7de;padding:.35rem .6rem;text-align:left}
th{background:#f6f8fa}.critical{color:#b42318;font-weight:600}.high{color:#c4320a;font-weight:600}.medium{color:#9a6700}
.low{color:#57606a}h1{margin-bottom:0}.muted{color:#57606a}</style></head><body>
<h1>Rapport d'entreprise</h1>
<p class="muted">{{.Tool}} · {{.GeneratedAt.Format "2006-01-02 15:04"}} UTC · maillon faible : <b>{{.Weakest}}</b></p>
{{with .Provenance}}{{range .Warnings}}<p class="high" role="alert">{{.}}</p>{{end}}{{end}}
<h2>Forêts</h2>
<table><tr><th>Forêt</th><th>Score</th><th>Niveau</th><th>Domaine le plus faible</th><th>Domaines</th></tr>
{{range .Forests}}<tr><td>{{.Root}}</td><td>{{pts .Score}}/100{{if .Indicative}} (indicatif){{end}}</td><td>{{.Level}}/5</td><td>{{.Weakest}}</td><td>{{range $i, $d := .Domains}}{{if $i}}, {{end}}{{$d}}{{end}}</td></tr>{{end}}
</table>
<h2>Approbations entre forêts</h2>
{{if .Links}}<table><tr><th>Domaine</th><th>Partenaire</th><th>Sens</th><th>Type</th><th>Filtrage des SID</th><th>Forêt partenaire</th><th>Écart de score</th></tr>
{{range .Links}}<tr><td>{{.From}}</td><td>{{.Partner}}</td><td>{{.Direction}}</td><td>{{.Kind}}</td><td>{{if .SIDFiltered}}oui{{else}}non{{end}}</td><td>{{if .ToForest}}{{.ToForest}}{{else}}non auditée{{end}}</td><td>{{if .ToForest}}{{pts .ScoreGap}}{{end}}</td></tr>{{end}}
</table>{{else}}<p>Aucune approbation vers une autre forêt.</p>{{end}}
<h2>Constats d'entreprise</h2>
{{range .Findings}}<p><span class="{{.Severity}}">[{{.Severity}}] {{.ID}}</span> {{.Title}}{{if not .Open}} <span class="muted">(accepté)</span>{{end}}<br>{{.Message}}<br><span class="muted">Objet(s) : {{range $i, $o := .Objects}}{{if $i}} ; {{end}}{{$o}}{{end}}</span>{{range .Accepted}}<br><span class="muted">Accepté : {{.Object}}, par {{.ApprovedBy}} ({{.ID}}, jusqu'au {{.Expires}}) : {{.Justification}}</span>{{end}}</p>{{else}}<p>Aucun constat.</p>{{end}}
<h2>Matrice de conformité</h2>
<table><tr><th>Référentiel</th><th>Exigence</th><th>Titre</th><th>Statut</th></tr>
{{range .Compliance.Requirements}}<tr><td>{{.Framework}}</td><td>{{.ID}}</td><td>{{.Title}}</td><td>{{.Label}}</td></tr>{{end}}
</table>
{{range .Warnings}}<p class="muted">avertissement : {{.}}</p>{{end}}
{{with .Provenance}}<h2>Traçabilité de la preuve</h2>
<table><tr><th>Élément</th><th>SHA-256</th></tr>
{{range .Inputs}}<tr><td>{{.Name}}{{if .Encrypted}} (chiffré){{end}}</td><td><code>{{.SHA256}}</code></td></tr>{{end}}
<tr><td>Catalogue ({{.Catalogue.Rules}} règles)</td><td><code>{{.Catalogue.SHA256}}</code></td></tr>
{{with .ExceptionsSHA256}}<tr><td>Exceptions</td><td><code>{{.}}</code></td></tr>{{end}}
{{with .ExceptionsSignature}}<tr><td>Signature</td><td>{{.}}</td></tr>{{end}}
</table>
{{with .EmergencyAccounts}}<p class="muted">Comptes de secours déclarés : {{range $i, $a := .}}{{if $i}}, {{end}}{{$a}}{{end}}</p>{{end}}{{end}}
</body></html>
`))

// WriteHTML écrit le rapport HTML autonome.
func (r *Report) WriteHTML(w io.Writer) error { return htmlTmpl.Execute(w, r) }

// WriteText écrit le résumé lisible.
func (r *Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "Entreprise : %d forêt(s), maillon faible %s\n", len(r.Forests), r.Weakest)
	for _, f := range r.Forests {
		note := ""
		if f.Indicative {
			note = " (indicatif)"
		}
		fmt.Fprintf(w, "  %-28s %3.0f/100  niveau %d  domaine le plus faible %s%s\n", f.Root, f.Score, f.Level, f.Weakest, note)
	}
	if len(r.Links) > 0 {
		fmt.Fprintln(w, "\nApprobations vers une autre forêt :")
		for _, l := range r.Links {
			to := "forêt non auditée"
			if l.ToForest != "" {
				to = fmt.Sprintf("forêt %s, écart de score %.0f", l.ToForest, l.ScoreGap)
			}
			fmt.Fprintf(w, "  %s → %s (%s, %s, filtrage des SID : %v) : %s\n", l.From, l.Partner, l.Direction, l.Kind, l.SIDFiltered, to)
		}
	}
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "\nAucun constat d'entreprise.")
	}
	for _, f := range r.Findings {
		mark := ""
		if !f.Open() {
			mark = " (accepté)"
		}
		fmt.Fprintf(w, "\n[%s] %s : %s%s\n  %s\n  objet(s) : %s\n", f.Severity, f.ID, f.Title, mark, f.Message, strings.Join(f.Objects, " ; "))
		for _, a := range f.Accepted {
			fmt.Fprintf(w, "  accepté : %s par %s (%s, jusqu'au %s)\n", a.Object, a.ApprovedBy, a.ID, a.Expires)
		}
	}
	fmt.Fprintln(w, "\nConformité des approbations :")
	for _, q := range r.Compliance.Requirements {
		fmt.Fprintf(w, "  %-36s %s\n", q.ID, q.Label())
	}
	for _, m := range r.Warnings {
		fmt.Fprintf(w, "avertissement : %s\n", m)
	}
}

func writeAtomic(path, pattern string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return fmt.Errorf("écriture du rapport : %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := write(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("écriture du rapport : %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("écriture du rapport : %w", err)
	}
	if err := fsutil.Replace(tmp.Name(), path); err != nil {
		return fmt.Errorf("écriture du rapport : %w", err)
	}
	return nil
}

// WriteFile écrit le JSON dans un fichier (0600). WriteHTMLFile : le HTML.
func (r *Report) WriteFile(path string) error {
	return writeAtomic(path, ".rempart-enterprise-*.json", r.WriteJSON)
}

// WriteHTMLFile écrit le HTML dans un fichier (0600).
func (r *Report) WriteHTMLFile(path string) error {
	return writeAtomic(path, ".rempart-enterprise-*.html", r.WriteHTML)
}
