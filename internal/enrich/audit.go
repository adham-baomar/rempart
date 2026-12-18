// internal/enrich/audit.go
//
// Audit avancé des contrôleurs de domaine et des serveurs d'autorité de
// certification : collection audit_policy, un objet par couple (serveur, rôle).
//
// Pour chaque sous-catégorie exigée par le rôle, la valeur retenue est celle de
// la GPO de plus forte priorité qui la définit dans son audit.csv (même règle
// de priorité que le reste de dc_hardening ; GPO concurrentes au même niveau :
// la valeur la moins complète l'emporte). Une sous-catégorie qu'aucune GPO ne
// définit est comptée « sans audit » : les défauts de Windows ne sont pas
// évalués (ils varient avec la version et ne sont pas centralisés). L'audit
// local (auditpol) posé hors GPO n'est pas lisible à distance. L'audit hérité
// (catégories de GptTmpl.inf) n'est pas évalué non plus.
package enrich

import (
	"fmt"
	"math/bits"
	"strings"

	"github.com/adham75/rempart/internal/model"
)

// Rôles d'un serveur audité.
const (
	AuditRoleDC = "dc"
	AuditRoleCA = "ca"
)

// auditRequirement : sous-catégorie exigée et valeur minimale (masque).
type auditRequirement struct {
	GUID, Name string
	Min        int
}

const (
	auS  = model.AuditSuccess
	auF  = model.AuditFailure
	auSF = model.AuditSuccess | model.AuditFailure
)

// Sous-catégories exigées, d'après les recommandations de Microsoft et de
// l'ANSSI pour les contrôleurs de domaine (détection des attaques sur
// Kerberos, la réplication, les comptes et groupes privilégiés).
var dcAuditRequirements = []auditRequirement{
	{"0cce923f-69ae-11d9-bed3-505054503030", "Validation des informations d'identification", auSF},
	{"0cce9242-69ae-11d9-bed3-505054503030", "Service d'authentification Kerberos", auSF},
	{"0cce9240-69ae-11d9-bed3-505054503030", "Opérations de ticket de service Kerberos", auSF},
	{"0cce9235-69ae-11d9-bed3-505054503030", "Gestion des comptes d'utilisateurs", auSF},
	{"0cce9236-69ae-11d9-bed3-505054503030", "Gestion des comptes d'ordinateurs", auS},
	{"0cce9237-69ae-11d9-bed3-505054503030", "Gestion des groupes de sécurité", auS},
	{"0cce923a-69ae-11d9-bed3-505054503030", "Autres événements de gestion des comptes", auS},
	{"0cce923b-69ae-11d9-bed3-505054503030", "Accès au service d'annuaire", auF},
	{"0cce923c-69ae-11d9-bed3-505054503030", "Modification du service d'annuaire", auS},
	{"0cce9215-69ae-11d9-bed3-505054503030", "Ouverture de session", auSF},
	{"0cce921b-69ae-11d9-bed3-505054503030", "Ouverture de session spéciale", auS},
	{"0cce922f-69ae-11d9-bed3-505054503030", "Modification de la stratégie d'audit", auS},
	{"0cce9228-69ae-11d9-bed3-505054503030", "Utilisation de privilèges sensibles", auSF},
}

// Autorités de certification : l'émission et la révocation (Services de
// certification) ainsi que les accès et changements qui touchent le serveur.
var caAuditRequirements = []auditRequirement{
	{"0cce9221-69ae-11d9-bed3-505054503030", "Services de certification", auSF},
	{"0cce9215-69ae-11d9-bed3-505054503030", "Ouverture de session", auSF},
	{"0cce921b-69ae-11d9-bed3-505054503030", "Ouverture de session spéciale", auS},
	{"0cce9235-69ae-11d9-bed3-505054503030", "Gestion des comptes d'utilisateurs", auSF},
	{"0cce9237-69ae-11d9-bed3-505054503030", "Gestion des groupes de sécurité", auS},
	{"0cce922f-69ae-11d9-bed3-505054503030", "Modification de la stratégie d'audit", auS},
	{"0cce922b-69ae-11d9-bed3-505054503030", "Création du processus", auS},
}

// AuditPolicy est l'audit avancé d'un serveur pour un rôle.
type AuditPolicy struct {
	// Name : compte ordinateur ; le même serveur peut figurer pour deux rôles.
	Name        string `json:"name" expr:"name"`
	DNSHostName string `json:"dnsHostName" expr:"dnsHostName"`
	Role        string `json:"role" expr:"role"`
	// Evaluated : au moins une GPO appliquée porte un audit.csv lu.
	Evaluated bool `json:"evaluated" expr:"evaluated"`
	Checked   int  `json:"checked" expr:"checked"`
	// Missing : sous-catégories insuffisantes, avec la valeur exigée et la
	// valeur effective (« Ouverture de session : exigé réussite et échec,
	// effectif réussite (GPO « X ») »).
	Missing []string `json:"missing" expr:"missing"`
}

func auditLabel(v int) string {
	switch v {
	case auSF:
		return "réussite et échec"
	case auS:
		return "réussite"
	case auF:
		return "échec"
	}
	return "aucun audit"
}

// auditSetting cherche la valeur d'une sous-catégorie dans les GPO appliquées.
func auditSetting(gpos []appliedGPO, guid string) (setting, bool) {
	get := func(c *model.GPOContent) (int, bool) {
		// Plusieurs lignes pour un GUID : la dernière du fichier l'emporte.
		v, ok := 0, false
		for _, s := range c.AuditPolicy {
			if s.GUID == guid {
				v, ok = s.Value, true
			}
		}
		return v, ok
	}
	return fromGPOs(gpos, get, func(a, b int) bool { return bits.OnesCount(uint(a)) < bits.OnesCount(uint(b)) })
}

func enrichAudit(snap *model.Snapshot, computers []Computer) []AuditPolicy {
	out := []AuditPolicy{}
	if snap.Containers == nil {
		return out
	}
	caHosts := map[string]bool{}
	if snap.ADCS != nil {
		for _, es := range snap.ADCS.EnrollmentServices {
			if h := strings.ToLower(strings.TrimSuffix(es.DNSHostName, ".")); h != "" {
				caHosts[h] = true
			}
		}
	}
	for _, c := range computers {
		if !c.Enabled {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(c.DNSHostName, "."))
		var roles []string
		if c.DomainController {
			roles = append(roles, AuditRoleDC)
		}
		if host != "" && caHosts[host] {
			roles = append(roles, AuditRoleCA)
		}
		if len(roles) == 0 {
			continue
		}
		gpos := gposAppliedTo(snap.Containers, snap.Domain.DN, c.DistinguishedName)
		evaluated := false
		for _, a := range gpos {
			if a.gpo.Content != nil && a.gpo.Content.AuditFile {
				evaluated = true
			}
		}
		for _, role := range roles {
			reqs := dcAuditRequirements
			if role == AuditRoleCA {
				reqs = caAuditRequirements
			}
			p := AuditPolicy{Name: c.SAMAccountName, DNSHostName: c.DNSHostName, Role: role, Evaluated: evaluated, Checked: len(reqs), Missing: []string{}}
			for _, r := range reqs {
				s, found := auditSetting(gpos, r.GUID)
				eff, origin := 0, "aucune GPO ne la définit"
				if found {
					eff, origin = s.value, s.origin
				}
				if eff&r.Min != r.Min {
					p.Missing = append(p.Missing, fmt.Sprintf("%s : exigé %s, effectif %s (%s)", r.Name, auditLabel(r.Min), auditLabel(eff), origin))
				}
			}
			out = append(out, p)
		}
	}
	return out
}

// auditUnavailable explique pourquoi audit_policy ne peut pas être évaluée.
func auditUnavailable(snap *model.Snapshot) string {
	if snap.Meta.HasSource(model.SourceSMBGPOContent) {
		return ""
	}
	return "le contenu des GPO (smb_gpo_content) n'a pas été collecté : relancer la collecte sous Windows avec --auth sspi"
}
