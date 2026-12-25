// internal/report/sarif.go
//
// Export SARIF 2.1.0 (OASIS) du rapport, pour les outils qui consomment ce
// format : gestionnaires de vulnérabilités (DefectDojo…), Azure DevOps, SIEM.
//
// Chaque objet en défaut devient un résultat. Les objets AD n'ont pas
// d'emplacement physique (fichier, ligne) : ils sont décrits par un
// emplacement logique (nom et DN). L'empreinte partielle
// « rempart/v1 » (règle + domaine + objet) permet aux outils de suivre un même
// constat d'un audit à l'autre. Les règles non évaluées ou en erreur sont
// signalées comme notifications d'exécution, pas comme résultats.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	toolURI      = "https://github.com/adham-baomar/rempart"
)

// Niveaux SARIF et note « security-severity » (0 à 10, convention reprise par
// la plupart des outils) par sévérité Rempart.
var sarifLevels = map[string]string{"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
var securitySeverity = map[string]string{"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool         `json:"tool"`
	AutomationDetails sarifAutomation   `json:"automationDetails"`
	Invocations       []sarifInvocation `json:"invocations"`
	Results           []sarifResult     `json:"results"`
	Properties        map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifAutomation struct {
	ID string `json:"id"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	StartTimeUTC               string              `json:"startTimeUtc,omitempty"`
	EndTimeUTC                 string              `json:"endTimeUtc,omitempty"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level      string         `json:"level"`
	Message    sarifText      `json:"message"`
	Descriptor *sarifRefID    `json:"descriptor,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifRefID struct {
	ID string `json:"id"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Properties          map[string]any     `json:"properties,omitempty"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifLogical struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName,omitempty"`
	Kind               string `json:"kind"`
}

// WriteSARIF écrit le rapport au format SARIF 2.1.0.
func (r *Report) WriteSARIF(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{r.sarifRun()}})
}

// sarifRun construit le run SARIF du domaine.
func (r *Report) sarifRun() sarifRun {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: "Rempart", Version: r.Tool.Version, InformationURI: toolURI, Rules: []sarifRule{},
		}},
		AutomationDetails: sarifAutomation{ID: "rempart/" + strings.ToLower(r.Domain.DNSName) + "/"},
		Results:           []sarifResult{},
		Properties: map[string]any{
			"domain": r.Domain.DNSName, "domainSid": r.Domain.SID,
			"score": r.Score.Score, "maturityLevel": r.Score.Level, "indicative": r.Score.Indicative,
		},
	}
	if r.Provenance != nil {
		run.Properties["provenance"] = r.Provenance
	}
	inv := sarifInvocation{ExecutionSuccessful: true}
	if !r.Collection.StartedAt.IsZero() {
		inv.StartTimeUTC = r.Collection.StartedAt.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	if !r.GeneratedAt.IsZero() {
		inv.EndTimeUTC = r.GeneratedAt.UTC().Format("2006-01-02T15:04:05.000Z")
	}

	for _, f := range r.Findings {
		idx := len(run.Tool.Driver.Rules)
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRuleOf(f))
		switch f.Status {
		case "not_evaluated", "error":
			level := "note"
			if f.Status == "error" {
				level, inv.ExecutionSuccessful = "error", false
			}
			inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, sarifNotification{
				Level:      level,
				Message:    sarifText{Text: fmt.Sprintf("%s %s : %s", f.RuleID, statusLabels[f.Status], f.Reason)},
				Descriptor: &sarifRefID{ID: f.RuleID},
			})
			continue
		case "fail":
		default:
			continue
		}
		for _, m := range f.Matches {
			res := sarifResult{
				RuleID: f.RuleID, RuleIndex: idx, Level: labelOr(sarifLevels, f.Severity),
				Message: sarifText{Text: m.Message},
				Locations: []sarifLocation{{LogicalLocations: []sarifLogical{{
					Name: m.Object, FullyQualifiedName: dnOf(m.Fields), Kind: "object",
				}}}},
				PartialFingerprints: map[string]string{"rempart/v1": fingerprint(r.Domain.DNSName, f.RuleID, m.Object)},
				Properties:          map[string]any{"tier0": m.Tier0, "evidence": m.Fields},
			}
			if a := f.AcceptanceOf(m.Object); a != nil {
				// Acceptation de risque : suppression SARIF « externe » acceptée.
				res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted",
					Justification: fmt.Sprintf("%s (%s, approuvé par %s, jusqu'au %s)", a.Justification, a.ID, a.ApprovedBy, a.Expires)}}
			}
			run.Results = append(run.Results, res)
		}
	}
	run.Invocations = []sarifInvocation{inv}
	return run
}

// WriteSARIFFile écrit l'export SARIF de façon atomique, avec les droits 0600.
func (r *Report) WriteSARIFFile(path string) error {
	return writeAtomic(path, ".rempart-report-*.sarif", r.WriteSARIF)
}

func sarifRuleOf(f Finding) sarifRule {
	tags := append([]string{"security", "active-directory", f.Category}, f.Tags...)
	for _, t := range f.References.MITRE {
		tags = append(tags, "mitre:"+t)
	}
	for _, a := range f.References.ANSSI {
		tags = append(tags, "anssi:"+a)
	}
	sort.Strings(tags[3:])
	var md strings.Builder
	md.WriteString(f.Remediation.Summary)
	if f.Remediation.PowerShell != "" {
		md.WriteString("\n\n```powershell\n" + strings.TrimRight(f.Remediation.PowerShell, "\n") + "\n```\n")
	}
	rule := sarifRule{
		ID: f.RuleID, Name: ruleName(f.RuleID),
		ShortDescription:     sarifText{Text: f.Title},
		FullDescription:      sarifText{Text: strings.TrimSpace(f.Description)},
		Help:                 sarifText{Text: strings.TrimSpace(f.Remediation.Summary), Markdown: strings.TrimSpace(md.String())},
		DefaultConfiguration: sarifConfig{Level: labelOr(sarifLevels, f.Severity)},
		Properties: map[string]any{
			"tags": tags, "security-severity": labelOr(securitySeverity, f.Severity), "precision": "high",
			"severity": f.Severity, "anssiLevel": f.ANSSILevel, "weight": f.Weight, "effort": f.Remediation.Effort,
		},
	}
	if len(f.References.Links) > 0 {
		rule.HelpURI = f.References.Links[0]
	}
	return rule
}

// ruleName donne un identifiant lisible en PascalCase (RMP-KRB-001 -> RmpKrb001).
func ruleName(id string) string {
	var b strings.Builder
	for _, p := range strings.Split(id, "-") {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]) + strings.ToLower(p[1:]))
	}
	return b.String()
}

// dnOf renvoie le DN de l'objet s'il figure dans les preuves.
func dnOf(fields map[string]any) string {
	if s, ok := fields["distinguishedName"].(string); ok {
		return s
	}
	return ""
}

func fingerprint(domain, rule, object string) string {
	h := sha256.Sum256([]byte(strings.ToLower(domain) + "\x00" + rule + "\x00" + strings.ToLower(object)))
	return hex.EncodeToString(h[:16])
}
