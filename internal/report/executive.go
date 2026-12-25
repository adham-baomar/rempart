// internal/report/executive.go
//
// Synthèse exécutive (COMEX / RSSI, v3.0) : deux pages en tête du rapport HTML
// d'un domaine. Page 1 : score, tendance, risques métier. Page 2 : plan
// d'action à 30, 90 et 180 jours et chemins à couper en priorité. Tout est
// dérivé des constats du rapport ; rien n'est ajouté au JSON.
package report

import (
	"cmp"
	"slices"
	"strings"
)

// Executive porte ce que les constats seuls ne disent pas : l'exposition du
// Tier 0 et les coupures proposées (calculées par le simulateur).
type Executive struct {
	Exposed int // comptes non privilégiés pouvant atteindre le Tier 0
	Cuts    []ExecutiveCut
	// PathsLeft : chemins qui restent après les coupures proposées.
	PathsLeft int
}

// ExecutiveCut est une coupure proposée et l'exposition qui la suit.
type ExecutiveCut struct {
	Action  string
	Exposed int
	Score   float64
}

// Scénarios de risque métier.
const (
	riskDomain = iota
	riskIdentity
	riskPKI
	riskDetection
	riskRecovery
)

var riskLabels = [...]struct{ Title, Impact string }{
	riskDomain:    {"Prise de contrôle du domaine", "Un attaquant devient administrateur : arrêt de l'activité, rançongiciel à l'échelle du parc, reconstruction de l'annuaire."},
	riskIdentity:  {"Vol d'identités et de mots de passe", "Usurpation d'utilisateurs ou de comptes de service, accès aux données et aux applications métier."},
	riskPKI:       {"Usurpation par les certificats (PKI)", "Authentifications contrefaites et accès durable, qui survivent à un changement de mot de passe."},
	riskDetection: {"Attaque non détectée", "Traces insuffisantes : intrusion longue, enquête impossible, obligations de notification mal tenues."},
	riskRecovery:  {"Reprise impossible après un incident", "Restauration lente ou impossible, attaquant toujours présent après remédiation."},
}

// riskOverrides : règles dont le risque n'est pas celui de leur famille.
var riskOverrides = map[string]int{
	"RMP-AUDIT": riskDetection, "RMP-PROTO-029": riskDetection, "RMP-PROTO-034": riskDetection,
	"RMP-PKI-020": riskDetection, "RMP-PKI-025": riskDetection,
	"RMP-PROTO-035": riskRecovery, "RMP-PROTO-044": riskRecovery, "RMP-KRB-013": riskRecovery,
	"RMP-PRIV-003": riskRecovery,
	// Privilèges donnés ou exposés par GPO, et systèmes hors support.
	"RMP-PROTO-014": riskDomain, "RMP-PROTO-015": riskDomain, "RMP-PROTO-016": riskDomain,
	"RMP-PROTO-017": riskDomain, "RMP-PROTO-018": riskDomain, "RMP-PROTO-019": riskDomain,
	"RMP-PROTO-020": riskDomain, "RMP-PROTO-024": riskDomain, "RMP-PROTO-041": riskDomain,
}

var riskFamilies = map[string]int{"RMP-KRB": riskIdentity, "RMP-PROTO": riskIdentity, "RMP-PKI": riskPKI}

// riskOf classe une règle ; les familles restantes (ACL, PRIV, TIER, HYB et
// règles externes) touchent au contrôle du domaine.
func riskOf(id string) int {
	if r, ok := riskOverrides[id]; ok {
		return r
	}
	family := id
	if i := strings.LastIndexByte(id, '-'); i > 0 {
		family = id[:i]
	}
	if r, ok := riskOverrides[family]; ok {
		return r
	}
	if r, ok := riskFamilies[family]; ok {
		return r
	}
	return riskDomain
}

// executiveLines borne les lignes par échéance, pour tenir sur une page.
const (
	executiveLines    = 6
	executiveExamples = 2
)

// ExecutiveRisk est un risque métier avec des défauts ouverts.
type ExecutiveRisk struct {
	Title, Impact, Severity string
	Rules                   int
	Examples                []string
}

// ExecutivePhase est une échéance du plan d'action.
type ExecutivePhase struct {
	Label string
	Items []Finding
	More  int
}

// ExecutiveView est la synthèse passée au gabarit.
type ExecutiveView struct {
	Risks  []ExecutiveRisk // du plus grave au moins grave
	Phases []ExecutivePhase
	Open   int // règles en défaut non entièrement acceptées
	// BySeverity : ces règles par sévérité.
	BySeverity map[string]int
}

// phaseOf : 0 (30 jours), 1 (90 jours) ou 2 (180 jours) selon la gravité et
// l'effort de correction (1 à 4).
func phaseOf(f Finding) int {
	switch {
	case f.Severity == "critical", f.Severity == "high" && f.Remediation.Effort <= 2:
		return 0
	case f.Severity == "high", f.Severity == "medium" && f.Remediation.Effort <= 2:
		return 1
	}
	return 2
}

// ExecutiveSummary dérive la synthèse des constats.
func (r *Report) ExecutiveSummary() ExecutiveView {
	var open []Finding
	for _, f := range r.Findings {
		if f.Status == "fail" && !f.FullyAccepted {
			open = append(open, f)
		}
	}
	rank := func(s string) int {
		if n, ok := sevRank[s]; ok {
			return n
		}
		return len(sevRank)
	}
	slices.SortFunc(open, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(rank(a.Severity), rank(b.Severity)),
			cmp.Compare(a.Remediation.Effort, b.Remediation.Effort), cmp.Compare(a.RuleID, b.RuleID))
	})
	v := ExecutiveView{Open: len(open), BySeverity: map[string]int{}, Phases: []ExecutivePhase{
		{Label: "Sous 30 jours"}, {Label: "Sous 90 jours"}, {Label: "Sous 180 jours"}}}
	var risks [len(riskLabels)]ExecutiveRisk
	for _, f := range open { // triés : le premier de chaque risque est le pire
		v.BySeverity[f.Severity]++
		x := &risks[riskOf(f.RuleID)]
		if x.Rules == 0 {
			x.Severity = f.Severity
		}
		x.Rules++
		if len(x.Examples) < executiveExamples {
			x.Examples = append(x.Examples, f.Title)
		}
		p := &v.Phases[phaseOf(f)]
		if len(p.Items) < executiveLines {
			p.Items = append(p.Items, f)
		} else {
			p.More++
		}
	}
	for i, x := range risks {
		if x.Rules > 0 {
			x.Title, x.Impact = riskLabels[i].Title, riskLabels[i].Impact
			v.Risks = append(v.Risks, x)
		}
	}
	slices.SortStableFunc(v.Risks, func(a, b ExecutiveRisk) int {
		return cmp.Or(cmp.Compare(rank(a.Severity), rank(b.Severity)), cmp.Compare(b.Rules, a.Rules))
	})
	return v
}
