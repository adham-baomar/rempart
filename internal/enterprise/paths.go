// internal/enterprise/paths.go
//
// Chemins à travers les approbations (v2.1) :
//
//   - RMP-ENT-004 : un compte d'une forêt atteint le Tier 0 d'une autre qui
//     l'approuve, par les droits ou appartenances que cette autre forêt donne à
//     un principal de la première (lui-même, ou un principal qu'il contrôle) ;
//   - RMP-ENT-005 : historique des SID accepté depuis une forêt où un compte
//     ordinaire atteint le Tier 0.
//
// Le filtrage des SID ne protège pas du premier cas : les SID authentiques d'un
// partenaire sont toujours acceptés. L'authentification sélective rend le
// chemin conditionnel (le droit « Autorisé à s'authentifier » n'est pas lu).
package enterprise

import (
	"fmt"
	"strings"

	"github.com/adham-baomar/rempart/internal/enrich"
)

// maxCrossPaths borne les chemins rapportés par couple de forêts.
const maxCrossPaths = 20

// maxNames borne les noms cités dans un message.
const maxNames = 5

// Principaux bien connus que tout compte d'une forêt approuvée porte aussi.
var everyoneSIDs = []string{"S-1-1-0", "S-1-5-11"}

type domainView struct {
	forest int
	name   string
	sid    string
	view   *enrich.PathView
	er     *enrich.Result
}

// trusting indique si le domaine to (forêt i) accepte l'authentification des
// comptes du domaine from (forêt j), et si elle est sélective.
func trusting(r *Report, in []ForestInput, i, j int, to, from string) (ok, selective bool) {
	for _, l := range r.Links {
		if l.FromForest != in[i].Root || l.ToForest != in[j].Root || l.Direction == "inbound" {
			continue
		}
		// Une approbation de forêt vaut pour tous les domaines des deux forêts,
		// une approbation externe pour les deux seuls domaines qu'elle relie.
		if l.Kind == "forest" || (strings.EqualFold(l.From, to) && strings.EqualFold(l.Partner, from)) {
			if !l.Selective {
				return true, false
			}
			ok, selective = true, true
		}
	}
	return ok, selective
}

func pathFindings(r *Report, in []ForestInput) []Finding {
	var views []domainView
	for i, f := range in {
		for _, d := range f.Domains {
			if v := enrich.NewPathView(d.Er); v != nil {
				views = append(views, domainView{forest: i, name: d.Snap.Domain.DNSName, sid: d.Snap.Domain.SID.String(), view: v, er: d.Er})
			}
		}
	}
	// exposed : forêts où un compte ordinaire atteint le Tier 0 sans condition.
	exposed := map[int]string{}
	for _, d := range views {
		for _, p := range append(append([]enrich.ControlPath(nil), d.er.ControlPaths...), d.er.AttackPaths...) {
			if !p.Conditional && exposed[d.forest] == "" {
				exposed[d.forest] = fmt.Sprintf("%s (%s)", p.Name, d.name)
			}
		}
	}

	var out []Finding
	count := map[[2]int]int{}
	add := func(from, to int, message string, conditional bool) {
		k := [2]int{from, to}
		count[k]++
		if count[k] > maxCrossPaths {
			if count[k] == maxCrossPaths+1 {
				r.Warnings = append(r.Warnings, fmt.Sprintf("chemins de %s vers %s : plus de %d, les suivants ne sont pas détaillés", in[from].Root, in[to].Root, maxCrossPaths))
			}
			return
		}
		sev := "critical"
		if conditional {
			sev = "high"
			message += " Chemin conditionnel."
		}
		out = append(out, Finding{ID: "RMP-ENT-004", Severity: sev,
			Title:   "Chemin d'une forêt vers le Tier 0 d'une autre",
			Message: message, Forests: uniq([]string{in[from].Root, in[to].Root})})
	}

	for _, b := range views {
		for _, a := range views {
			if a.forest == b.forest {
				continue
			}
			ok, selective := trusting(r, in, b.forest, a.forest, b.name, a.name)
			if !ok {
				continue
			}
			note := ""
			if selective {
				note = " (authentification sélective : le droit de s'authentifier reste à vérifier)"
			}
			for _, sid := range b.view.ForeignSIDs(a.sid) {
				path, reach := b.view.ReachTier0(sid)
				if !reach {
					continue
				}
				who, kind := sid, ""
				home := a.view.Principal(sid)
				if home != nil {
					who, kind = home.Name, home.Kind
				}
				var entry []string
				conditional := selective || path.Conditional
				if home != nil && home.Privileged {
					// Le principal est au Tier 0 de sa forêt : il faut d'abord y
					// arriver.
					if exposed[a.forest] == "" {
						continue
					}
					entry = append(entry, "un compte ordinaire atteint le Tier 0 de "+in[a.forest].Root+", par exemple "+exposed[a.forest])
				} else {
					ctrl := a.view.Controllers(sid)
					// Membre direct du Tier 0 sans intermédiaire : RMP-ENT-003 le dit déjà.
					if path.Length == 0 && len(ctrl) == 0 && kind != enrich.KindGroup {
						continue
					}
					if kind == enrich.KindGroup {
						if m := a.view.Members(sid); len(m) > 0 {
							entry = append(entry, "membres du groupe : "+names(m))
						}
					}
					if len(ctrl) > 0 {
						entry = append(entry, "contrôlé aussi par : "+strings.Join(ctrl[0].Steps, " ; "))
						if len(ctrl) > 1 {
							entry = append(entry, fmt.Sprintf("et %d autre(s) principal(aux)", len(ctrl)-1))
						}
						conditional = conditional || ctrl[0].Conditional
					}
					if kind == enrich.KindGroup && len(entry) == 0 && path.Length == 0 {
						continue // groupe vide : rien à exploiter aujourd'hui
					}
				}
				target := "est dans le Tier 0 de " + b.name
				if path.Length > 0 {
					target = "atteint le Tier 0 de " + b.name + " : " + strings.Join(path.Steps, " ; ")
				}
				msg := fmt.Sprintf("%s (forêt %s) %s%s.", who, in[a.forest].Root, target, note)
				if len(entry) > 0 {
					msg += " Accès : " + strings.Join(entry, " ; ") + "."
				}
				add(a.forest, b.forest, msg, conditional)
			}
			for _, sid := range everyoneSIDs {
				path, reach := b.view.ReachTier0(sid)
				if !reach || path.Length == 0 {
					continue
				}
				add(a.forest, b.forest, fmt.Sprintf("Tout compte de la forêt %s atteint le Tier 0 de %s%s : %s.", in[a.forest].Root, b.name, note, strings.Join(path.Steps, " ; ")), selective || path.Conditional)
				break
			}
		}
	}

	// RMP-ENT-005 : historique des SID accepté depuis une forêt exposée.
	for _, l := range r.Links {
		if l.ToForest == "" || l.Direction == "inbound" || l.SIDFiltered {
			continue
		}
		from := indexOf(l.ToForest, in)
		if exposed[from] == "" {
			continue
		}
		for _, b := range views {
			if !strings.EqualFold(b.name, l.From) {
				continue
			}
			groups := b.view.PrivilegedDomainGroups(b.sid)
			if len(groups) == 0 {
				continue
			}
			out = append(out, Finding{ID: "RMP-ENT-005", Severity: "high",
				Title: "Historique des SID accepté depuis une forêt exposée",
				Message: fmt.Sprintf("%s accepte l'historique des SID venant de %s, où un compte ordinaire atteint le Tier 0 (%s). Qui prend %s peut se présenter avec le SID d'un groupe privilégié de %s : %s. Activer le filtrage des SID sur l'approbation.",
					l.From, l.Partner, exposed[from], l.ToForest, l.From, names(groups)),
				Forests: uniq([]string{l.FromForest, l.ToForest})})
		}
	}
	return out
}

func names(n []string) string {
	if len(n) > maxNames {
		return fmt.Sprintf("%s et %d autre(s)", strings.Join(n[:maxNames], ", "), len(n)-maxNames)
	}
	return strings.Join(n, ", ")
}
