// internal/enterprise/enterprise.go
//
// Vue d'entreprise (v2.0-beta, étape 3A) : rapproche plusieurs collectes de
// forêt, chacune faite avec ses propres identifiants, sans jamais connecter les
// forêts entre elles. Les approbations de chaque domaine sont reliées à la forêt
// partenaire collectée (par nom DNS ou SID de domaine) ; des constats propres
// à l'entreprise en découlent :
//
//   - RMP-ENT-001 : approbation vers une forêt non auditée ;
//   - RMP-ENT-002 : approbation qui expose une forêt à un partenaire dont le
//     score est nettement plus faible (le maillon faible fixe le niveau réel) ;
//   - RMP-ENT-003 : principal d'une forêt auditée, membre d'un groupe Tier 0
//     d'une autre forêt (la forêt d'origine fait alors partie du Tier 0) ;
//   - RMP-ENT-004 et 005 : chemins à travers les approbations (paths.go).
//
// Ces constats ne passent pas par le moteur de règles (qui évalue un domaine) :
// ils n'entrent pas dans le score d'un domaine. Leur description est au
// catalogue (rules/enterprise), ce qui leur ouvre les exceptions et la matrice
// de conformité (catalogue.go).
package enterprise

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/compliance"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
)

// Kind identifie un rapport d'entreprise.
const Kind = "enterprise"

// GapThreshold : écart de score (points) à partir duquel un partenaire plus
// faible est signalé.
const GapThreshold = 20.0

// DomainInput : un domaine collecté et analysé.
type DomainInput struct {
	Snap *model.Snapshot
	Er   *enrich.Result
}

// ForestInput : une forêt collectée et analysée.
type ForestInput struct {
	Root       string
	Score      float64
	Level      int
	Indicative bool
	Weakest    string
	Domains    []DomainInput
}

// Report est le rapport d'entreprise.
type Report struct {
	ReportVersion int       `json:"report_version"`
	Kind          string    `json:"kind"`
	GeneratedAt   time.Time `json:"generated_at"`
	Tool          string    `json:"tool"`
	Forests       []Forest  `json:"forests"`
	Links         []Link    `json:"links"`
	Findings      []Finding `json:"findings"`
	// Weakest : forêt dont le score est le plus faible (maillon faible).
	Weakest  string   `json:"weakest_forest"`
	Warnings []string `json:"warnings"`
	// Compliance : matrice de conformité des constats d'entreprise.
	Compliance *compliance.Matrix `json:"compliance"`
	// Exceptions : exceptions RMP-ENT confrontées aux constats.
	Exceptions []exceptions.ItemStatus `json:"exceptions,omitempty"`
	// Provenance : empreintes des collectes et du catalogue (v2.2).
	Provenance *report.Provenance `json:"provenance,omitempty"`
}

// Forest résume une forêt collectée.
type Forest struct {
	Root       string   `json:"root"`
	Score      float64  `json:"score"`
	Level      int      `json:"level"`
	Indicative bool     `json:"indicative,omitempty"`
	Weakest    string   `json:"weakest_domain"`
	Domains    []string `json:"domains"`
}

// Link est une approbation entre forêts (ou vers un partenaire non audité).
type Link struct {
	From        string `json:"from"` // domaine qui porte l'approbation
	FromForest  string `json:"from_forest"`
	Partner     string `json:"partner"`
	PartnerSID  string `json:"partner_sid,omitempty"`
	ToForest    string `json:"to_forest,omitempty"` // vide : partenaire non audité
	Direction   string `json:"direction"`           // bidirectional, outbound, inbound
	Kind        string `json:"kind"`                // forest, external
	SIDFiltered bool   `json:"sid_filtered"`
	// Selective : authentification sélective.
	Selective bool    `json:"selective,omitempty"`
	ScoreGap  float64 `json:"score_gap,omitempty"` // score propre - score partenaire (si audité)
}

// Finding est un constat d'entreprise.
type Finding struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Message  string   `json:"message"`
	Forests  []string `json:"forests"`
	// Objects : noms à reprendre dans « objects: » d'une exception.
	Objects []string `json:"objects"`
	// Accepted : objets couverts par une exception.
	Accepted []Acceptance `json:"accepted,omitempty"`

	pair [2]int // RMP-ENT-004 : forêts d'origine et cible
}

// Acceptance est un objet d'un constat couvert par une exception.
type Acceptance struct {
	Object string `json:"object"`
	exceptions.Ref
}

// Open indique qu'au moins un objet du constat n'est pas accepté.
func (f Finding) Open() bool { return len(f.Accepted) < len(f.Objects) }

// Build rapproche les forêts. Il faut au moins une forêt.
func Build(in []ForestInput, version string, now time.Time) (*Report, error) {
	return BuildWith(in, version, now, nil)
}

// BuildWith est Build avec des exceptions RMP-ENT (nil : aucune).
func BuildWith(in []ForestInput, version string, now time.Time, set *exceptions.Set) (*Report, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("aucune forêt à rapprocher")
	}
	r := &Report{ReportVersion: 1, Kind: Kind, GeneratedAt: now.UTC(), Tool: "rempart " + version,
		Forests: []Forest{}, Links: []Link{}, Findings: []Finding{}, Warnings: []string{}}

	byDomain := map[string]int{} // nom DNS en minuscules -> index de forêt
	bySID := map[string]int{}
	byRoot := map[string]int{}
	for i, f := range in {
		key := strings.ToLower(f.Root)
		if j, dup := byRoot[key]; dup {
			return nil, fmt.Errorf("la forêt %s figure deux fois (entrées %d et %d)", f.Root, j+1, i+1)
		}
		byRoot[key] = i
		fo := Forest{Root: f.Root, Score: f.Score, Level: f.Level, Indicative: f.Indicative, Weakest: f.Weakest, Domains: []string{}}
		for _, d := range f.Domains {
			name := strings.ToLower(d.Snap.Domain.DNSName)
			if j, dup := byDomain[name]; dup && j != i {
				return nil, fmt.Errorf("le domaine %s figure dans deux forêts (%s et %s)", name, in[j].Root, f.Root)
			}
			byDomain[name] = i
			if sid := d.Snap.Domain.SID.String(); !d.Snap.Domain.SID.IsZero() {
				bySID[sid] = i
			}
			fo.Domains = append(fo.Domains, d.Snap.Domain.DNSName)
		}
		sort.Strings(fo.Domains)
		r.Forests = append(r.Forests, fo)
		if i == 0 || f.Score < in[indexOf(r.Weakest, in)].Score {
			r.Weakest = f.Root
		}
	}

	type linkKey struct{ a, b string }
	seen := map[linkKey]bool{}
	for i, f := range in {
		for _, d := range f.Domains {
			for _, t := range d.Snap.Trusts {
				if t.Has(model.TrustWithinForest) {
					continue
				}
				l := Link{From: d.Snap.Domain.DNSName, FromForest: f.Root, Partner: t.Partner, PartnerSID: t.SID,
					Direction: direction(t), Kind: "external", SIDFiltered: t.Has(model.TrustQuarantinedDomain),
					Selective: t.Has(model.TrustCrossOrganization)}
				if t.Has(model.TrustForestTransitive) {
					l.Kind = "forest"
					l.SIDFiltered = !t.Has(model.TrustTreatAsExternal)
				}
				j, ok := byDomain[strings.ToLower(t.Partner)]
				if !ok && t.SID != "" {
					j, ok = bySID[t.SID]
				}
				if ok && j != i {
					l.ToForest = in[j].Root
					l.ScoreGap = f.Score - in[j].Score
				} else if ok {
					continue // approbation vers un autre domaine de la même forêt
				}
				k := linkKey{strings.ToLower(l.From), strings.ToLower(l.Partner)}
				if seen[k] {
					continue
				}
				seen[k] = true
				r.Links = append(r.Links, l)
			}
		}
	}
	sort.Slice(r.Links, func(a, b int) bool {
		if r.Links[a].From != r.Links[b].From {
			return r.Links[a].From < r.Links[b].From
		}
		return r.Links[a].Partner < r.Links[b].Partner
	})

	r.Findings = append(r.Findings, linkFindings(r)...)
	r.Findings = append(r.Findings, memberFindings(in, byDomain, bySID)...)
	r.Findings = append(r.Findings, pathFindings(r, in)...)
	if err := r.catalogue(in, set, now); err != nil {
		return nil, err
	}
	return r, nil
}

// sortFindings : les constats les plus graves d'abord.
func (r *Report) sortFindings() {
	sort.SliceStable(r.Findings, func(a, b int) bool {
		return sevRank(r.Findings[a].Severity) > sevRank(r.Findings[b].Severity)
	})
}

func indexOf(root string, in []ForestInput) int {
	for i, f := range in {
		if f.Root == root {
			return i
		}
	}
	return 0
}

func direction(t model.Trust) string {
	switch {
	case t.Inbound() && t.Outbound():
		return "bidirectional"
	case t.Outbound():
		return "outbound"
	default:
		return "inbound"
	}
}

func sevRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	}
	return 1
}

// linkFindings : RMP-ENT-001 et RMP-ENT-002.
func linkFindings(r *Report) []Finding {
	var out []Finding
	var unaudited, unknown []string
	forests := map[string][]string{}
	for _, l := range r.Links {
		if l.ToForest == "" {
			unaudited = append(unaudited, fmt.Sprintf("%s → %s (%s)", l.From, l.Partner, l.Direction))
			unknown = append(unknown, l.From+" → "+l.Partner)
		}
	}
	if len(unaudited) > 0 {
		out = append(out, Finding{ID: "RMP-ENT-001", Objects: unknown,
			Message: "Le niveau de sécurité du partenaire est inconnu : " + strings.Join(unaudited, " ; ") + ". Collecter le partenaire et relancer « rempart merge » pour mesurer le risque.",
			Forests: forestsOf(r, func(l Link) bool { return l.ToForest == "" })})
	}
	// Le partenaire peut s'authentifier chez nous si l'approbation est sortante
	// (nous l'approuvons) ; un partenaire nettement plus faible expose la forêt.
	var weak, weakLinks []string
	for _, l := range r.Links {
		if l.ToForest == "" || l.Direction == "inbound" || l.ScoreGap < GapThreshold {
			continue
		}
		weak = append(weak, fmt.Sprintf("%s approuve %s (%.0f points de moins : %s)", l.From, l.Partner, l.ScoreGap, l.Direction))
		weakLinks = append(weakLinks, l.From+" → "+l.Partner)
		forests[l.FromForest] = append(forests[l.FromForest], l.ToForest)
	}
	if len(weak) > 0 {
		var names []string
		for f, to := range forests {
			names = append(names, f)
			names = append(names, to...)
		}
		out = append(out, Finding{ID: "RMP-ENT-002", Objects: weakLinks,
			Message: strings.Join(weak, " ; ") + ". Un compte compromis dans la forêt la plus faible peut s'authentifier dans l'autre : le niveau réel de la forêt la mieux protégée est celui du partenaire. Activer l'authentification sélective et le filtrage des SID, ou corriger d'abord la forêt faible.",
			Forests: uniq(names)})
	}
	return out
}

func forestsOf(r *Report, keep func(Link) bool) []string {
	var out []string
	for _, l := range r.Links {
		if keep(l) {
			out = append(out, l.FromForest)
		}
	}
	return uniq(out)
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// memberFindings : RMP-ENT-003. Un membre externe d'un groupe Tier 0 dont le
// compte appartient à une forêt auditée est résolu dans sa forêt d'origine.
func memberFindings(in []ForestInput, byDomain, bySID map[string]int) []Finding {
	var out []Finding
	for i, f := range in {
		for _, d := range f.Domains {
			if d.Er == nil {
				continue
			}
			for _, m := range d.Er.ExternalTier0Members {
				if m.MemberSID == "" || !m.Enabled {
					continue
				}
				home := homeDomain(m.MemberSID, bySID)
				if home < 0 || home == i {
					continue
				}
				who := m.Member
				priv := ""
				if p := lookup(in[home], m.MemberSID); p != nil {
					who = p.Name
					if p.Privileged {
						priv = " ; il est lui-même privilégié dans sa forêt"
					}
				}
				out = append(out, Finding{ID: "RMP-ENT-003",
					Objects: []string{who + "@" + domainName(in[home], m.MemberSID) + " → " + m.Group + "@" + d.Snap.Domain.DNSName},
					Message: fmt.Sprintf("%s (forêt %s) est membre de %s dans %s (forêt %s)%s : la forêt %s fait partie du Tier 0 de %s.", who, in[home].Root, m.Group, d.Snap.Domain.DNSName, f.Root, priv, in[home].Root, f.Root),
					Forests: uniq([]string{f.Root, in[home].Root})})
			}
		}
	}
	return out
}

// homeDomain renvoie l'index de la forêt dont le domaine a le SID de domaine du
// membre (le SID du membre moins son RID), ou -1.
func homeDomain(memberSID string, bySID map[string]int) int {
	i := strings.LastIndex(memberSID, "-")
	if i < 0 {
		return -1
	}
	if j, ok := bySID[memberSID[:i]]; ok {
		return j
	}
	return -1
}

// domainName : nom DNS du domaine de la forêt auquel appartient le SID.
func domainName(f ForestInput, sid string) string {
	dom := sid[:strings.LastIndex(sid, "-")]
	for _, d := range f.Domains {
		if d.Snap.Domain.SID.String() == dom {
			return d.Snap.Domain.DNSName
		}
	}
	return f.Root
}

func lookup(f ForestInput, sid string) *enrich.Principal {
	dom := sid[:strings.LastIndex(sid, "-")]
	for _, d := range f.Domains {
		if d.Er == nil || d.Er.Directory == nil || d.Snap.Domain.SID.String() != dom {
			continue
		}
		for _, p := range d.Er.Directory.Principals() {
			if p.SID == sid {
				return p
			}
		}
	}
	return nil
}
