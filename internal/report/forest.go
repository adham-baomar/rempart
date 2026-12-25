// internal/report/forest.go
//
// Rapport de forêt : un rapport complet par domaine collecté (même contenu
// qu'une analyse de domaine), plus une synthèse de la forêt.
//
//   - Score de forêt : celui du domaine le plus faible. La forêt est la
//     frontière de sécurité d'Active Directory : la compromission d'un seul
//     domaine (administrateurs d'un domaine enfant compris) suffit à atteindre
//     les autres par l'historique de SID, la configuration ou le schéma. Le
//     score est indicatif si un domaine l'est, ou si un domaine n'a pas été
//     collecté.
//   - Constats communs : AD CS est décrit dans la partition de configuration,
//     commune à la forêt. Ses constats (catégorie pki) apparaissent dans le
//     rapport de chaque domaine, et le score de chacun en tient compte ; la
//     synthèse les regroupe une seule fois, avec les domaines concernés.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
)

// KindForest identifie un rapport de forêt (champ kind).
const KindForest = "forest"

// forestWideCategory : catégorie des règles portant sur la configuration
// commune à la forêt.
const forestWideCategory = "pki"

// ForestReport est le rapport d'une collecte de forêt.
type ForestReport struct {
	ReportVersion int         `json:"report_version"`
	Kind          string      `json:"kind"`
	Tool          Tool        `json:"tool"`
	GeneratedAt   time.Time   `json:"generated_at"`
	Forest        ForestInfo  `json:"forest"`
	Score         ForestScore `json:"score"`
	// ForestWide : constats AD CS regroupés pour toute la forêt.
	ForestWide []SharedFinding `json:"forest_wide"`
	// Domains : rapport complet de chaque domaine collecté.
	Domains    []*Report   `json:"domains"`
	Provenance *Provenance `json:"provenance,omitempty"`
	// Trend : comparaison avec un rapport de forêt antérieur (analyze --baseline),
	// pour le seul rapport HTML ; absente du JSON.
	Trend *ForestDiff `json:"-"`
}

// ForestInfo décrit la forêt et l'état de collecte de chaque domaine.
type ForestInfo struct {
	RootDomain      string         `json:"root_domain"`
	FunctionalLevel int            `json:"functional_level"`
	CollectedAt     time.Time      `json:"collected_at"`
	Domains         []ForestDomain `json:"domains"`
	Warnings        []string       `json:"warnings"`
}

// ForestDomain résume un domaine de la forêt.
type ForestDomain struct {
	DNSName     string `json:"dns_name"`
	NetBIOSName string `json:"netbios_name,omitempty"`
	Parent      string `json:"parent,omitempty"`
	Root        bool   `json:"root"`
	Disabled    bool   `json:"disabled,omitempty"`
	Collected   bool   `json:"collected"`
	// Error : raison d'une collecte absente ou incomplète.
	Error      string  `json:"error,omitempty"`
	Score      float64 `json:"score"`
	Level      int     `json:"level"`
	Indicative bool    `json:"indicative"`
	Failing    int     `json:"failing_rules"`
}

// ForestScore est le score de la forêt.
type ForestScore struct {
	Score            float64 `json:"score"`
	Level            int     `json:"level"`
	Indicative       bool    `json:"indicative"`
	IndicativeReason string  `json:"indicative_reason,omitempty"`
	// WeakestDomain : domaine qui fixe le score de la forêt.
	WeakestDomain string `json:"weakest_domain"`
}

// SharedFinding regroupe un constat commun à la forêt.
type SharedFinding struct {
	RuleID   string        `json:"rule_id"`
	Title    string        `json:"title"`
	Severity string        `json:"severity"`
	Category string        `json:"category"`
	Matches  []SharedMatch `json:"matches"`
}

// SharedMatch est un objet en défaut et les domaines où il l'est.
type SharedMatch struct {
	Object  string   `json:"object"`
	Tier0   bool     `json:"tier0"`
	Message string   `json:"message"`
	Domains []string `json:"domains"`
}

// BuildForest assemble le rapport de forêt à partir des rapports de domaine
// (dans l'ordre des snapshots du fichier de forêt).
func BuildForest(b *model.ForestBundle, reports []*Report, toolVersion string, now time.Time) *ForestReport {
	fr := &ForestReport{
		ReportVersion: ReportVersion,
		Kind:          KindForest,
		Tool:          Tool{Name: "rempart", Version: toolVersion},
		GeneratedAt:   now.UTC(),
		Forest: ForestInfo{
			RootDomain: b.Forest.RootDomain, FunctionalLevel: b.Forest.FunctionalLevel,
			CollectedAt: b.Meta.StartedAt, Warnings: nonNil(b.Meta.Warnings),
		},
		Domains: reports,
	}
	byName := map[string]*Report{}
	for _, r := range reports {
		byName[strings.ToLower(r.Domain.DNSName)] = r
	}
	errs := map[string]string{}
	for _, e := range b.Meta.Errors {
		errs[strings.ToLower(e.Domain)] = e.Message
	}
	var missing []string
	for _, d := range b.Forest.Domains {
		fd := ForestDomain{DNSName: d.DNSName, NetBIOSName: d.NetBIOSName, Parent: d.Parent, Root: d.Root, Disabled: d.Disabled,
			Error: errs[strings.ToLower(d.DNSName)]}
		if r := byName[strings.ToLower(d.DNSName)]; r != nil {
			fd.Collected = true
			fd.Score, fd.Level, fd.Indicative = r.Score.Score, r.Score.Level, r.Score.Indicative
			fd.Failing = r.Summary.ByStatus[rules.StatusFail]
		} else if !d.Disabled {
			missing = append(missing, d.DNSName)
		}
		fr.Forest.Domains = append(fr.Forest.Domains, fd)
	}
	if fr.Forest.Domains == nil {
		fr.Forest.Domains = []ForestDomain{}
	}

	// Score : domaine le plus faible (score, puis niveau, puis ordre).
	var reasons []string
	for i, r := range reports {
		if i == 0 || r.Score.Score < fr.Score.Score || (r.Score.Score == fr.Score.Score && r.Score.Level < fr.Score.Level) {
			fr.Score.Score, fr.Score.Level, fr.Score.WeakestDomain = r.Score.Score, r.Score.Level, r.Domain.DNSName
		}
		if r.Score.Indicative {
			reasons = append(reasons, fmt.Sprintf("score de %s indicatif", r.Domain.DNSName))
		}
	}
	if len(missing) > 0 {
		reasons = append([]string{fmt.Sprintf("domaine(s) non collecté(s) : %s", strings.Join(missing, ", "))}, reasons...)
	}
	if len(reasons) > 0 {
		fr.Score.Indicative = true
		fr.Score.IndicativeReason = strings.Join(reasons, " ; ")
	}

	fr.ForestWide = sharedFindings(reports)
	return fr
}

// sharedFindings regroupe les défauts AD CS de tous les domaines, objet par
// objet (même règle, même objet), en gardant le premier message rencontré.
func sharedFindings(reports []*Report) []SharedFinding {
	var out []SharedFinding
	index := map[string]int{}
	for _, r := range reports {
		for _, f := range r.Findings {
			if f.Category != forestWideCategory || f.Status != rules.StatusFail {
				continue
			}
			i, ok := index[f.RuleID]
			if !ok {
				out = append(out, SharedFinding{RuleID: f.RuleID, Title: f.Title, Severity: f.Severity, Category: f.Category})
				i = len(out) - 1
				index[f.RuleID] = i
			}
			sf := &out[i]
			for _, m := range f.Matches {
				found := false
				for j := range sf.Matches {
					if sf.Matches[j].Object == m.Object {
						sf.Matches[j].Domains = append(sf.Matches[j].Domains, r.Domain.DNSName)
						sf.Matches[j].Tier0 = sf.Matches[j].Tier0 || m.Tier0
						found = true
						break
					}
				}
				if !found {
					sf.Matches = append(sf.Matches, SharedMatch{Object: m.Object, Tier0: m.Tier0, Message: m.Message, Domains: []string{r.Domain.DNSName}})
				}
			}
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		if sa, sb := severityRank[out[a].Severity], severityRank[out[b].Severity]; sa != sb {
			return sa < sb
		}
		return out[a].RuleID < out[b].RuleID
	})
	if out == nil {
		out = []SharedFinding{}
	}
	return out
}

// IsForestWide indique si la règle porte sur la configuration commune à la forêt.
func IsForestWide(category string) bool { return category == forestWideCategory }

// WriteJSON écrit le rapport de forêt, indenté.
func (fr *ForestReport) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(fr)
}

// WriteFile écrit le rapport JSON de forêt de façon atomique, réservé au compte courant.
func (fr *ForestReport) WriteFile(path string) error {
	return writeAtomic(path, ".rempart-report-*.json", fr.WriteJSON)
}

// WriteCSV écrit les défauts de tous les domaines (colonne domaine), avec un
// seul en-tête.
func (fr *ForestReport) WriteCSV(w io.Writer, opt CSVOptions) error {
	cw, err := newCSVWriter(w, opt)
	if err != nil {
		return err
	}
	for _, r := range fr.Domains {
		if err := r.writeCSVRows(cw); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteCSVFile écrit l'export CSV de façon atomique, réservé au compte courant.
func (fr *ForestReport) WriteCSVFile(path string, opt CSVOptions) error {
	return writeAtomic(path, ".rempart-report-*.csv", func(w io.Writer) error { return fr.WriteCSV(w, opt) })
}

// WriteSARIF écrit un run SARIF par domaine.
func (fr *ForestReport) WriteSARIF(w io.Writer) error {
	runs := make([]sarifRun, 0, len(fr.Domains))
	for _, r := range fr.Domains {
		run := r.sarifRun()
		run.Properties["forest"] = fr.Forest.RootDomain
		run.Properties["forestScore"] = fr.Score.Score
		runs = append(runs, run)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: runs})
}

// WriteSARIFFile écrit l'export SARIF de façon atomique, réservé au compte courant.
func (fr *ForestReport) WriteSARIFFile(path string) error {
	return writeAtomic(path, ".rempart-report-*.sarif", fr.WriteSARIF)
}

// AnyReport est un rapport JSON lu par ReadAnyReport : rapport de domaine ou
// de forêt (exactement l'un des deux).
type AnyReport struct {
	Domain *Report
	Forest *ForestReport
}

// ReadAnyReport lit un rapport de domaine ou de forêt.
func ReadAnyReport(r io.Reader) (AnyReport, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return AnyReport{}, fmt.Errorf("rapport JSON illisible : %w", err)
	}
	var probe struct {
		ReportVersion int    `json:"report_version"`
		Kind          string `json:"kind"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return AnyReport{}, fmt.Errorf("rapport JSON illisible : %w", err)
	}
	switch probe.Kind {
	case "":
		rep, err := ReadReport(strings.NewReader(string(data)))
		return AnyReport{Domain: rep}, err
	case KindForest:
		if err := checkReportVersion(probe.ReportVersion); err != nil {
			return AnyReport{}, err
		}
		var fr ForestReport
		if err := json.Unmarshal(data, &fr); err != nil {
			return AnyReport{}, fmt.Errorf("rapport de forêt illisible : %w", err)
		}
		for _, d := range fr.Domains {
			if d == nil {
				return AnyReport{}, errors.New("rapport de forêt : rapport de domaine vide")
			}
		}
		return AnyReport{Forest: &fr}, nil
	default:
		return AnyReport{}, fmt.Errorf("type de rapport %q inconnu : mettre Rempart à jour", probe.Kind)
	}
}

func checkReportVersion(v int) error {
	if v == 0 {
		return errors.New("ce fichier n'est pas un rapport Rempart (report_version absent) ; un snapshot de collecte doit d'abord passer par « rempart analyze -o »")
	}
	if v > ReportVersion {
		return fmt.Errorf("rapport au format %d, plus récent que ce binaire (format %d) : mettre Rempart à jour", v, ReportVersion)
	}
	return nil
}

// forestHTMLData est la vue du gabarit forest.html.tmpl.
type forestHTMLData struct {
	F             *ForestReport
	Trend         *ForestDiff
	CSS           template.CSS
	JS            template.JS
	CSP           string
	Severities    []string
	Rows          []forestRow
	Sections      []forestSection
	HasIndicative bool
}

type forestRow struct {
	D      ForestDomain
	Anchor string
}

type forestSection struct {
	V domainView
}

// WriteHTML écrit le rapport HTML autonome de la forêt : synthèse, constats
// communs, puis le rapport de chaque domaine.
func (fr *ForestReport) WriteHTML(w io.Writer) error {
	t, err := templateWithTitles(fr.Domains...)
	if err != nil {
		return err
	}
	data := forestHTMLData{F: fr, Trend: fr.Trend, CSS: template.CSS(reportCSS), JS: template.JS(reportJS), CSP: reportCSP, Severities: severities}
	anchors := map[string]string{}
	for i, r := range fr.Domains {
		prefix := fmt.Sprintf("d%d-", i+1)
		anchors[strings.ToLower(r.Domain.DNSName)] = prefix + "top"
		data.Sections = append(data.Sections, forestSection{V: newDomainView(r, prefix)})
	}
	for _, d := range fr.Forest.Domains {
		data.Rows = append(data.Rows, forestRow{D: d, Anchor: anchors[strings.ToLower(d.DNSName)]})
		if d.Collected && d.Indicative {
			data.HasIndicative = true
		}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "forest.html.tmpl", data); err != nil {
		return fmt.Errorf("rapport HTML de forêt : %w", err)
	}
	_, err = buf.WriteTo(w)
	return err
}

// WriteHTMLFile écrit le rapport HTML de forêt de façon atomique, réservé au compte courant.
func (fr *ForestReport) WriteHTMLFile(path string) error {
	return writeAtomic(path, ".rempart-report-*.html", fr.WriteHTML)
}
