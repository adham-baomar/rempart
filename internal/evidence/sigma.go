// internal/evidence/sigma.go
//
// Règles Sigma : utilisation d'un droit d'un chemin ouvert par les comptes qui
// le détiennent, et nouveaux membres des groupes traversés. Journal Sécurité
// des contrôleurs de domaine.
package evidence

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Rule est une règle Sigma prête à écrire.
type Rule struct {
	Name    string // nom de fichier
	Content []byte
}

type sigmaRule struct {
	Title          string         `yaml:"title"`
	ID             string         `yaml:"id"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	Author         string         `yaml:"author"`
	Tags           []string       `yaml:"tags"`
	LogSource      map[string]any `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	FalsePositives []string       `yaml:"falsepositives"`
	Level          string         `yaml:"level"`
}

// sigmaValue neutralise les jokers Sigma dans une valeur exacte.
func sigmaValue(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`).Replace(s)
}

// ruleID : UUID stable tiré du contenu, pour qu'un nouvel export remplace les
// mêmes règles dans le SIEM.
func ruleID(key string) string {
	h := sha256.Sum256([]byte("rempart-sigma|" + key))
	h[6], h[8] = h[6]&0x0f|0x50, h[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

var memberEvents = []int{4728, 4732, 4756}

// SigmaRules renvoie les règles, sans doublon, dans l'ordre des chemins.
func (s *Set) SigmaRules() ([]Rule, error) {
	var out []Rule
	seen := map[string]bool{}
	for _, p := range s.paths {
		for _, x := range p.steps {
			if x.to.DN == "" {
				continue
			}
			kind := "droit"
			if x.member {
				kind = "membre"
			}
			key := kind + "|" + strings.ToLower(x.to.DN)
			if !x.member {
				key += "|" + x.from.SID
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			r := s.rule(p, x)
			r.ID = ruleID(s.Domain + "|" + key)
			data, err := yaml.Marshal(r)
			if err != nil {
				return nil, err
			}
			out = append(out, Rule{Name: fmt.Sprintf("rempart-%s-%s.yml", kind, r.ID[:8]), Content: data})
		}
	}
	return out, nil
}

func (s *Set) rule(p path, x step) sigmaRule {
	r := sigmaRule{
		Status: "experimental", Author: "Rempart",
		LogSource: map[string]any{"product": "windows", "service": "security"},
		Detection: map[string]any{},
	}
	hasSID := strings.HasPrefix(x.to.SID, "S-1-")
	context := fmt.Sprintf("Chemin ouvert vers le Tier 0 de %s : %s vers %s. Exige l'audit des modifications du service d'annuaire et de la gestion des comptes sur les contrôleurs de domaine.",
		oneLine(s.Domain), oneLine(p.source), oneLine(p.target))
	if x.member {
		r.Title = oneLine("Nouveau membre dans " + x.to.Name + ", groupe d'un chemin vers le Tier 0")
		r.Description = "Tout nouveau membre hérite du chemin. " + context
		r.Tags = []string{"attack.persistence", "attack.t1098"}
		r.Detection["sel_ajout"] = map[string]any{"EventID": memberEvents, "TargetSid": x.to.SID}
		r.Detection["condition"] = "sel_ajout"
		r.FalsePositives = []string{"Ajout approuvé par un administrateur"}
		r.Level = "medium"
		return r
	}
	r.Title = oneLine("Utilisation des droits de " + x.from.Name + " sur " + x.to.Name)
	r.Description = "Les détenteurs d'un chemin agissent sur sa cible. " + context
	r.Tags = []string{"attack.privilege-escalation", "attack.t1098"}
	r.FalsePositives = []string{"Administration courante faite avec ces comptes : à traiter comme un écart au tiering"}
	r.Level = "high"
	r.Detection["sel_objet"] = map[string]any{"EventID": 5136, "ObjectDN": sigmaValue(x.to.DN)}
	if hasSID {
		switch x.to.Kind {
		case enrich.KindUser, enrich.KindComputer:
			r.Detection["sel_compte"] = map[string]any{"EventID": []int{4724, 4738, 4742, 4781}, "TargetSid": x.to.SID}
		case enrich.KindGroup:
			r.Detection["sel_groupe"] = map[string]any{"EventID": memberEvents, "TargetSid": x.to.SID}
		}
	}
	if x.dcsync {
		r.Title = oneLine("Réplication (DCSync) demandée par " + x.from.Name)
		r.Tags = []string{"attack.credential-access", "attack.t1003.006"}
		r.Level = "critical"
		r.Detection = map[string]any{"sel_replication": map[string]any{"EventID": 4662,
			"Properties|contains": []string{winsec.RightDSReplicationGetChangesAll.String()}}}
	}
	condition := "1 of sel_*"
	if who := s.subjects[x.from.SID]; len(who) > 0 {
		r.Detection["auteur"] = map[string]any{"SubjectUserSid": slices.Clone(who)}
		condition += " and auteur"
	}
	r.Detection["condition"] = condition
	return r
}
