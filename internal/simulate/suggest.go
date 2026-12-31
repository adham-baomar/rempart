// internal/simulate/suggest.go
//
// Plan de coupures (« simulate --suggest ») : à chaque étape, les retraits
// possibles sur les chemins restants (appartenance ou droit) sont triés sur le
// graphe, le meilleur est appliqué au snapshot, puis l'analyse complète est
// rejouée. Les chemins déviés réapparaissent donc à l'étape suivante.
//
// Un chemin AD CS se coupe en retirant les droits du principal sur le modèle
// ou l'autorité (PathHop.CutOn). Ce qui ne se retire pas (délégation
// Kerberos, droits de gestion d'autorité lus dans son registre, groupe local,
// portée d'une GPO) n'est pas proposé : les chemins qui restent sont listés.
package simulate

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// MaxSuggestions borne le nombre d'étapes d'un plan (une analyse par étape).
const MaxSuggestions = 20

// Step est une coupure du plan et l'état qui la suit.
type Step struct {
	Applied
	// Action : la coupure à faire, en une phrase pour la direction.
	Action string `json:"action"`
	// Flag : option de « simulate » qui rejoue la coupure.
	Flag      string   `json:"flag"`
	Exposed   int      `json:"exposed_after"`
	Paths     int      `json:"paths_after"`
	Score     float64  `json:"score_after"`
	Level     int      `json:"level_after"`
	Fixed     []string `json:"rules_fixed"` // règles qui redeviennent conformes
	Regressed []string `json:"rules_failed"`
}

// Plan est le résultat de Suggest.
type Plan struct {
	Domain  string    `json:"domain"`
	Changes []Applied `json:"changes,omitempty"` // retraits demandés avant le plan
	Exposed int       `json:"exposed_before"`
	Paths   int       `json:"paths_before"`
	Score   float64   `json:"score_before"`
	Level   int       `json:"level_before"`
	Steps   []Step    `json:"steps"`
	// Remaining : chemins certains qui restent après le plan.
	Remaining []Path `json:"paths_remaining"`
}

// Analyze rejoue l'analyse complète d'un snapshot.
type Analyze func(*model.Snapshot) (*enrich.Result, *report.Report)

type candidate struct {
	cuts   []enrich.Cut // arêtes que le retrait ôte
	change Change
	flag   string
	action string
	uses   int // chemins qui empruntent ce pas
}

// candidates liste les retraits possibles sur les chemins certains. Un droit
// hérité est proposé sur le conteneur qui le pose.
func candidates(snap *model.Snapshot, er *enrich.Result) []candidate {
	names := map[string]*enrich.Principal{}
	for _, p := range er.Directory.Principals() {
		names[p.SID] = p
	}
	// Les nœuds hors annuaire (conteneurs, GPO) sont connus par les arêtes.
	for _, list := range [][]enrich.ControlEdge{er.ControlEdges, er.HopEdges} {
		for _, e := range list {
			names[e.Trustee.SID], names[e.Target.SID] = e.Trustee, e.Target
		}
	}
	all := securables(snap)
	byKey := map[Change]*candidate{}
	for _, list := range [][]enrich.ControlPath{er.ControlPaths, er.AttackPaths} {
		for _, p := range list {
			if p.Conditional {
				continue
			}
			for _, h := range p.Chain {
				if (h.Tech != "" && h.CutOn == "") || (h.Kind != "member" && h.Kind != "rights") {
					continue
				}
				from, to := names[h.FromSID], names[h.ToSID]
				if from == nil || to == nil {
					continue
				}
				cut := enrich.Cut{From: h.FromSID, To: h.ToSID, Member: h.Kind == "member"}
				change := Change{Kind: KindRemoveMember, Source: from.SID, Target: to.SID}
				flag := fmt.Sprintf(`--remove-member "%s>%s"`, from.Name, to.Name)
				action := fmt.Sprintf("Retirer %s du groupe %s", from.Name, to.Name)
				cuts := []enrich.Cut{cut}
				if !cut.Member {
					target := to.DN
					if h.CutOn != "" {
						target, cuts[0].Object = h.CutOn, h.CutOn
					}
					if target == "" {
						target = to.Name
					}
					if sid, err := winsec.ParseSIDString(from.SID); err == nil {
						if source := origin(all, sid, target); source != target {
							target = source
							if h.CutOn == "" {
								cuts = append(cuts, enrich.Cut{From: h.FromSID, To: "dn:" + strings.ToLower(source)})
							}
						}
					}
					change = Change{Kind: KindRemoveACE, Source: from.SID, Target: target}
					flag = fmt.Sprintf(`--remove-ace "%s>%s"`, from.Name, target)
					action = fmt.Sprintf("Retirer les droits de %s sur %s", from.Name, shortName(target))
				}
				c := byKey[change]
				if c == nil {
					c = &candidate{change: change, flag: flag, action: action}
					byKey[change] = c
				}
				for _, x := range cuts {
					if !slices.Contains(c.cuts, x) {
						c.cuts = append(c.cuts, x)
					}
				}
				c.uses++
			}
		}
	}
	out := make([]candidate, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b candidate) int { return cmp.Compare(a.flag, b.flag) })
	return out
}

// shortName : le nom d'un objet désigné par son DN (« CN=x,… » -> « x »).
func shortName(dn string) string {
	upper := strings.ToUpper(dn)
	switch {
	case strings.HasPrefix(upper, "DC="):
		return "la racine du domaine"
	case !strings.HasPrefix(upper, "CN=") && !strings.HasPrefix(upper, "OU="):
		return dn
	}
	rdn := dn[3:]
	for i := 0; i < len(rdn); i++ {
		switch rdn[i] {
		case '\\':
			i++
		case ',':
			return rdn[:i]
		}
	}
	return rdn
}

// rank trie les coupures : moins de comptes exposés, puis moins de détenteurs
// de droits, puis le pas le plus emprunté.
func rank(er *enrich.Result, cs []candidate) []candidate {
	cuts := make([][]enrich.Cut, len(cs))
	for i, c := range cs {
		cuts[i] = c.cuts
	}
	left := er.CutEstimates(cuts)
	order := make([]int, len(cs))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Or(cmp.Compare(left[a].Accounts, left[b].Accounts), cmp.Compare(left[a].Holders, left[b].Holders),
			cmp.Compare(cs[b].uses, cs[a].uses))
	})
	out := make([]candidate, len(cs))
	for i, j := range order {
		out[i] = cs[j]
	}
	return out
}

// Suggest construit un plan d'au plus max coupures. snap est modifié.
func Suggest(snap *model.Snapshot, max int, analyze Analyze) *Plan {
	er, rep := analyze(snap)
	state := Capture(er, rep)
	plan := &Plan{Domain: snap.Domain.DNSName, Exposed: len(state.exposed), Paths: len(state.paths),
		Score: rep.Score.Score, Level: rep.Score.Level, Steps: []Step{}, Remaining: []Path{}}
	for len(plan.Steps) < max {
		var step *Step
		for _, c := range rank(er, candidates(snap, er)) {
			// Un pas qui ne se retire pas (groupe principal, droit implicite)
			// laisse le snapshot intact : on passe au suivant.
			applied, err := Apply(snap, []Change{c.change})
			if err != nil {
				continue
			}
			step = &Step{Applied: applied[0], Flag: c.flag, Action: c.action, Fixed: []string{}, Regressed: []string{}}
			break
		}
		if step == nil {
			break
		}
		nextER, nextRep := analyze(snap)
		next := Capture(nextER, nextRep)
		if d, err := report.Compare(rep, nextRep, false); err == nil {
			for _, r := range d.Rules {
				switch r.Change {
				case report.ChangeFixed:
					step.Fixed = append(step.Fixed, r.RuleID)
				case report.ChangeNewFailure:
					step.Regressed = append(step.Regressed, r.RuleID)
				}
			}
		}
		step.Exposed, step.Paths, step.Score, step.Level = len(next.exposed), len(next.paths), nextRep.Score.Score, nextRep.Score.Level
		plan.Steps = append(plan.Steps, *step)
		er, rep, state = nextER, nextRep, next
	}
	for _, p := range state.paths {
		if !p.Conditional {
			plan.Remaining = append(plan.Remaining, p)
		}
	}
	slices.SortFunc(plan.Remaining, func(a, b Path) int { return strings.Compare(a.Source, b.Source) })
	return plan
}

// WriteJSON écrit le plan en JSON.
func (p *Plan) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(p)
}

// WriteText écrit le plan lisible.
func (p *Plan) WriteText(w io.Writer) error {
	var b strings.Builder
	out := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	out("Plan de coupures pour %s. Rien n'est modifié dans l'annuaire.\n", p.Domain)
	for _, c := range p.Changes {
		out("Retrait demandé : %s\n", c.Description)
	}
	out("\nAujourd'hui : %d compte(s) pouvant atteindre le Tier 0, %d chemin(s), score %.1f (niveau %d)\n",
		p.Exposed, p.Paths, p.Score, p.Level)
	for i, s := range p.Steps {
		out("\n%d. %s\n", i+1, s.Description)
		for _, msg := range s.Warnings {
			out("   avertissement : %s\n", msg)
		}
		out("   ensuite : %d compte(s), %d chemin(s), score %.1f (niveau %d)\n", s.Exposed, s.Paths, s.Score, s.Level)
		if len(s.Fixed) > 0 {
			out("   règles corrigées : %s\n", strings.Join(s.Fixed, ", "))
		}
		if len(s.Regressed) > 0 {
			out("   règles qui passent en défaut : %s\n", strings.Join(s.Regressed, ", "))
		}
		out("   à rejouer : %s\n", s.Flag)
	}
	if len(p.Steps) == 0 {
		out("\nAucune coupure à proposer.\n")
	}
	if len(p.Remaining) > 0 {
		out("\nChemins restants (%d) :\n", len(p.Remaining))
		for i, path := range p.Remaining {
			if i == listMax {
				out("  … (+%d, voir --format json)\n", len(p.Remaining)-listMax)
				break
			}
			out("  - %s vers %s : %s\n", path.Source, path.Target, strings.Join(path.Steps, " ; "))
		}
		out("Augmenter --suggest, ou traiter à la main ce qui passe par une délégation, la gestion d'une autorité, un groupe local ou une GPO.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}
