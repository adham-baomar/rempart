// internal/report/json.go
//
// Rapport d'audit au format JSON : contrat stable et versionné entre Rempart et
// les outils qui le consomment (SIEM, tableaux de bord, mode diff, rapport HTML).
// Le rapport HTML (html.go) est produit à partir de la même structure.
// Sa structure est décrite par schemas/report.schema.json ; toute évolution
// incompatible incrémente ReportVersion.
//
// Le rapport ne contient aucun secret ni descripteur brut : uniquement les
// constats, leurs preuves, le score et le contexte de la collecte.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/fsutil"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/scoring"
)

// ReportVersion est la version du format produit.
const ReportVersion = 1

// Report est le rapport complet.
type Report struct {
	ReportVersion int            `json:"report_version"`
	Tool          Tool           `json:"tool"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Domain        Domain         `json:"domain"`
	Collection    Collection     `json:"collection"`
	Score         scoring.Result `json:"score"`
	Summary       Summary        `json:"summary"`
	Findings      []Finding      `json:"findings"`
	// Tiering : arborescence de tiering retenue (absente des rapports
	// antérieurs à la v1.2).
	Tiering *Tiering `json:"tiering,omitempty"`
	// AttackPaths : chemins vers le Tier 0 et mesure « pas jusqu'au Tier 0 »
	// (v2.0-beta) ; absent sans aucun chemin.
	AttackPaths *AttackPaths `json:"attack_paths,omitempty"`
	// Compliance : matrice de conformité par exigence (absente des rapports
	// antérieurs à la v2.0).
	Compliance *compliance.Matrix `json:"compliance,omitempty"`
	// Exceptions : acceptations de risque appliquées (--exceptions, v2.0) ;
	// absent sans fichier d'exceptions. Score reste le score MESURÉ, sans
	// exceptions (c'est lui que compare « diff ») ; ScoreWithExceptions est le
	// score où les défauts acceptés ne comptent pas.
	Exceptions          *ExceptionsSection `json:"exceptions,omitempty"`
	ScoreWithExceptions *scoring.Result    `json:"score_with_exceptions,omitempty"`
	// Provenance : empreintes des fichiers lus et du catalogue de règles, et
	// options qui changent le résultat (v2.2) ; absente des rapports antérieurs.
	Provenance *Provenance `json:"provenance,omitempty"`
	// Trend : comparaison avec un rapport antérieur (analyze --baseline), pour
	// le seul rapport HTML. Jamais écrite dans le JSON : le rapport reste le
	// même avec ou sans baseline.
	Trend *Diff `json:"-"`
	// Executive : complément de la synthèse COMEX du rapport HTML (v3.0).
	// Jamais écrit dans le JSON.
	Executive *Executive `json:"-"`
}

// ExceptionsSection résume les exceptions d'un domaine.
type ExceptionsSection struct {
	FormatVersion int                     `json:"format_version"`
	Source        string                  `json:"source,omitempty"`
	Total         int                     `json:"total"`
	Active        int                     `json:"active"`
	Expired       int                     `json:"expired"`
	Stale         int                     `json:"stale"`
	AcceptedCount int                     `json:"accepted_objects"`
	Items         []exceptions.ItemStatus `json:"items"`
	Warnings      []string                `json:"warnings"`
}

// Acceptance est un défaut accepté par une exception.
type Acceptance struct {
	Object string `json:"object"`
	exceptions.Ref
}

// Tiering résume les UO de tiering retenues pour l'analyse.
type Tiering struct {
	Tier0OUs    []TierOU `json:"tier0_ous"`
	Tier1OUs    []TierOU `json:"tier1_ous"`
	Tier2OUs    []TierOU `json:"tier2_ous"`
	Tier1Reason string   `json:"tier1_reason,omitempty"` // vide si le Tier 1 est analysé
	Tier0Hosts  []string `json:"tier0_hosts"`            // serveurs d'autorités hors UO Tier 0
}

// TierOU est une UO de tiering et son contenu.
type TierOU struct {
	DN        string   `json:"dn"`
	Source    string   `json:"source"` // auto ou option
	OUs       int      `json:"ous"`
	Computers int      `json:"computers"`
	Users     int      `json:"users"`
	Groups    int      `json:"groups"`
	GPOs      []string `json:"gpos"`
}

// TieringOf convertit le résultat de l'enrichissement.
func TieringOf(t *enrich.Tiering) *Tiering {
	if t == nil {
		return nil
	}
	conv := func(in []enrich.TierOU) []TierOU {
		out := make([]TierOU, 0, len(in))
		for _, o := range in {
			out = append(out, TierOU{DN: o.DN, Source: o.Source, OUs: o.OUs, Computers: o.Computers,
				Users: o.Users, Groups: o.Groups, GPOs: nonNil(o.GPOs)})
		}
		return out
	}
	return &Tiering{Tier0OUs: conv(t.Tier0OUs), Tier1OUs: conv(t.Tier1OUs), Tier2OUs: conv(t.Tier2OUs), Tier1Reason: t.Tier1Reason,
		Tier0Hosts: nonNil(t.Tier0Hosts)}
}

// Tool identifie le binaire qui a produit le rapport.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Domain résume le domaine audité.
type Domain struct {
	DNSName               string `json:"dns_name"`
	NetBIOSName           string `json:"netbios_name,omitempty"`
	SID                   string `json:"sid"`
	ForestDNSName         string `json:"forest_dns_name,omitempty"`
	FunctionalLevel       string `json:"functional_level,omitempty"`
	DomainFunctionalLevel int    `json:"domain_functional_level"`
}

// Collection résume la collecte dont provient l'analyse.
type Collection struct {
	ToolVersion string                  `json:"tool_version"`
	StartedAt   time.Time               `json:"started_at"`
	DurationMS  int64                   `json:"duration_ms"`
	DC          string                  `json:"dc"`
	Transport   string                  `json:"transport"`
	TLSVerified bool                    `json:"tls_verified"`
	AuthMethod  string                  `json:"auth_method"`
	Identity    string                  `json:"identity"`
	Sources     []string                `json:"sources"`
	Stats       map[string]int          `json:"stats,omitempty"`
	Warnings    []string                `json:"warnings"`
	Errors      []model.CollectionError `json:"errors"`
}

// Summary compte les règles par statut et les constats par sévérité.
type Summary struct {
	Rules      int            `json:"rules"`
	ByStatus   map[string]int `json:"by_status"`
	BySeverity map[string]int `json:"failing_by_severity"`
}

// Finding est le résultat d'une règle avec ses métadonnées.
type Finding struct {
	RuleID      string        `json:"rule_id"`
	Revision    int           `json:"revision"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Category    string        `json:"category"`
	Severity    string        `json:"severity"`
	ANSSILevel  int           `json:"anssi_level"`
	Weight      int           `json:"weight"`
	Status      string        `json:"status"`
	Reason      string        `json:"reason,omitempty"`
	Checked     int           `json:"checked"`
	Penalty     float64       `json:"penalty"`
	Tags        []string      `json:"tags"`
	References  References    `json:"references"`
	Remediation Remediation   `json:"remediation"`
	Matches     []rules.Match `json:"matches"`
	// Unread : objets non évalués faute de donnée.
	Unread []string `json:"unread,omitempty"`
	// Accepted : défauts couverts par une exception ; ils restent dans Matches.
	Accepted []Acceptance `json:"accepted,omitempty"`
	// FullyAccepted : tous les objets en défaut sont acceptés.
	FullyAccepted bool `json:"fully_accepted,omitempty"`
}

// AcceptanceOf donne l'exception qui accepte l'objet, le cas échéant.
func (f Finding) AcceptanceOf(object string) *Acceptance {
	for i := range f.Accepted {
		if exceptions.Normalize(f.Accepted[i].Object) == exceptions.Normalize(object) {
			return &f.Accepted[i]
		}
	}
	return nil
}

// OpenMatches compte les objets en défaut non acceptés.
func (f Finding) OpenMatches() int {
	n := 0
	for _, m := range f.Matches {
		if f.AcceptanceOf(m.Object) == nil {
			n++
		}
	}
	return n
}

// References regroupe les correspondances avec les référentiels.
type References struct {
	ANSSI []string `json:"anssi"`
	MITRE []string `json:"mitre"`
	CIS   []string `json:"cis"`
	Links []string `json:"links"`
}

// Remediation décrit la correction.
type Remediation struct {
	Summary    string   `json:"summary"`
	Effort     int      `json:"effort"`
	PowerShell string   `json:"powershell"`
	References []string `json:"references"`
}

// ScoreInputs convertit les constats en entrées du calcul de score.
func ScoreInputs(findings []rules.Finding) []scoring.Input {
	return ScoreInputsWith(findings, nil)
}

// ScoreInputsWith est ScoreInputs sans les défauts acceptés par une exception
// (nil : aucun) : une règle dont tous les objets sont acceptés compte comme
// conforme, et le Tier 0 ne se déduit que des objets restants.
func ScoreInputsWith(findings []rules.Finding, acc *exceptions.Applied) []scoring.Input {
	in := make([]scoring.Input, 0, len(findings))
	for _, f := range findings {
		r := f.Rule
		if r.Status == "deprecated" {
			continue
		}
		x := scoring.Input{
			RuleID: r.ID, Category: r.Category, Severity: r.Severity, ANSSILevel: r.ANSSILevel,
			Weight: r.Weight, Saturation: r.Saturation, Effort: r.Remediation.Effort,
			Evaluated: f.Status == rules.StatusPass || f.Status == rules.StatusFail,
		}
		for _, m := range f.Matches {
			if _, ok := acc.Lookup(r.ID, m.Object); ok {
				continue
			}
			x.Failing++
			if m.Tier0 {
				x.Tier0 = true
			}
		}
		in = append(in, x)
	}
	return in
}

// Build assemble le rapport.
func Build(snap *model.Snapshot, findings []rules.Finding, toolVersion string, now time.Time) *Report {
	return BuildWith(snap, findings, toolVersion, now, nil, "")
}

// BuildWith assemble le rapport avec les exceptions d'un domaine (nil : aucune ;
// source : chemin du fichier d'exceptions, pour mémoire).
func BuildWith(snap *model.Snapshot, findings []rules.Finding, toolVersion string, now time.Time, acc *exceptions.Applied, source string) *Report {
	score := scoring.Compute(ScoreInputs(findings))
	penalties := map[string]float64{}
	for _, r := range score.Rules {
		penalties[r.RuleID] = r.Penalty
	}
	m := snap.Meta
	rep := &Report{
		ReportVersion: ReportVersion,
		Tool:          Tool{Name: "rempart", Version: toolVersion},
		GeneratedAt:   now.UTC(),
		Domain: Domain{
			DNSName: snap.Domain.DNSName, NetBIOSName: snap.Domain.NetBIOSName, SID: snap.Domain.SID.String(),
			ForestDNSName: snap.Domain.ForestDNSName, FunctionalLevel: snap.Domain.FunctionalLevelLabel,
			DomainFunctionalLevel: snap.Domain.DomainFunctionalLevel,
		},
		Collection: Collection{
			ToolVersion: m.ToolVersion, StartedAt: m.StartedAt, DurationMS: m.Duration.Milliseconds(),
			DC: m.Connection.DC, Transport: m.Connection.Transport, TLSVerified: m.Connection.TLSVerified,
			AuthMethod: m.Connection.AuthMethod, Identity: m.Connection.Identity,
			Sources: nonNil(m.Sources), Stats: m.Stats, Warnings: nonNil(m.Warnings), Errors: m.Errors,
		},
		Score:   score,
		Summary: Summary{Rules: len(findings), ByStatus: map[string]int{}, BySeverity: map[string]int{}},
	}
	if rep.Collection.Errors == nil {
		rep.Collection.Errors = []model.CollectionError{}
	}
	for _, f := range findings {
		r := f.Rule
		rep.Summary.ByStatus[f.Status]++
		if f.Status == rules.StatusFail {
			rep.Summary.BySeverity[r.Severity]++
		}
		ff := Finding{
			RuleID: r.ID, Revision: r.Revision, Title: r.Title, Description: r.Description,
			Category: r.Category, Severity: r.Severity, ANSSILevel: r.ANSSILevel, Weight: r.Weight,
			Status: f.Status, Reason: f.Reason, Unread: f.Unread, Checked: f.Checked, Penalty: penalties[r.ID],
			Tags: nonNil(r.Tags),
			Remediation: Remediation{Summary: r.Remediation.Summary, Effort: r.Remediation.Effort,
				PowerShell: r.Remediation.PowerShell, References: nonNil(r.Remediation.References)},
			Matches: f.Matches,
			References: References{ANSSI: []string{}, MITRE: nonNil(r.References.MITRE), CIS: []string{},
				Links: nonNil(r.References.Links)},
		}
		if ff.Matches == nil {
			ff.Matches = []rules.Match{}
		}
		for _, a := range r.References.ANSSI {
			ff.References.ANSSI = append(ff.References.ANSSI, a.ID)
		}
		for _, c := range r.References.CIS {
			ff.References.CIS = append(ff.References.CIS, c.Benchmark+" "+c.Control)
		}
		for _, mt := range f.Matches {
			if ref, ok := acc.Lookup(r.ID, mt.Object); ok {
				ff.Accepted = append(ff.Accepted, Acceptance{Object: mt.Object, Ref: ref})
			}
		}
		ff.FullyAccepted = f.Status == rules.StatusFail && len(ff.Accepted) == len(ff.Matches) && len(ff.Matches) > 0
		rep.Findings = append(rep.Findings, ff)
	}
	if acc != nil {
		active, expired, stale := acc.Counts()
		withExc := scoring.Compute(ScoreInputsWith(findings, acc))
		rep.ScoreWithExceptions = &withExc
		rep.Exceptions = &ExceptionsSection{
			FormatVersion: exceptions.FormatVersion, Source: source, Total: len(acc.Items),
			Active: active, Expired: expired, Stale: stale, AcceptedCount: acc.Count(),
			Items: acc.Items, Warnings: acc.Warnings,
		}
	}
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	return rep
}

// WriteJSON écrit le rapport, indenté.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteFile écrit le rapport JSON de façon atomique, avec les droits 0600 :
// il décrit les faiblesses du domaine.
func (r *Report) WriteFile(path string) error {
	return writeAtomic(path, ".rempart-report-*.json", r.WriteJSON)
}

// writeAtomic écrit dans un fichier temporaire du même répertoire (créé en
// 0600 par os.CreateTemp) puis le renomme : un lecteur ne voit jamais de
// fichier partiel, et une erreur laisse l'éventuel fichier précédent intact.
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

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
