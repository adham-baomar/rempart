// internal/enrich/audit.go
//
// Audit avancé des contrôleurs de domaine et des serveurs d'autorité de
// certification : collection audit_policy, un objet par couple (serveur, rôle).
//
// Pour chaque sous-catégorie exigée par le rôle, la valeur effective est
// prise, dans l'ordre (v1.9) :
//
//  1. dans la GPO de plus forte priorité qui la définit dans son audit.csv
//     (stratégie d'audit avancée ; GPO concurrentes au même niveau : la valeur
//     la moins complète l'emporte) ;
//  2. sinon dans la stratégie d'audit de base ([Event Audit] de GptTmpl.inf)
//     de la catégorie qui la contient, si elle s'applique : aucune stratégie
//     avancée n'atteint le serveur, ou une GPO règle explicitement « Forcer
//     les paramètres de sous-catégorie… » (SCENoApplyLegacyAuditPolicy) à 0 ;
//     avec une stratégie avancée, Windows ignore la stratégie de base ;
//  3. sinon la valeur par défaut de Windows Server (relevée avec
//     auditpol /get /category:* sur un serveur Windows Server 2022 sans GPO
//     d'audit, et identique pour les DC pour les sous-catégories suivies).
//
// Un réglage local (auditpol /set, console de l'autorité) n'est pas lisible
// à distance : l'origine « défaut de Windows » le signale. La configuration
// par GPO reste la référence (ANSSI) : un réglage local se perd à la
// réinstallation et échappe au contrôle central.
package enrich

import (
	"fmt"
	"math/bits"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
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

// Catégories de la stratégie d'audit de base ([Event Audit]) qui contiennent
// les sous-catégories suivies.
var auditCategoryOf = map[string]string{
	"0cce923f-69ae-11d9-bed3-505054503030": "auditaccountlogon",
	"0cce9242-69ae-11d9-bed3-505054503030": "auditaccountlogon",
	"0cce9240-69ae-11d9-bed3-505054503030": "auditaccountlogon",
	"0cce9235-69ae-11d9-bed3-505054503030": "auditaccountmanage",
	"0cce9236-69ae-11d9-bed3-505054503030": "auditaccountmanage",
	"0cce9237-69ae-11d9-bed3-505054503030": "auditaccountmanage",
	"0cce923a-69ae-11d9-bed3-505054503030": "auditaccountmanage",
	"0cce923b-69ae-11d9-bed3-505054503030": "auditdsaccess",
	"0cce923c-69ae-11d9-bed3-505054503030": "auditdsaccess",
	"0cce9215-69ae-11d9-bed3-505054503030": "auditlogonevents",
	"0cce921b-69ae-11d9-bed3-505054503030": "auditlogonevents",
	"0cce922f-69ae-11d9-bed3-505054503030": "auditpolicychange",
	"0cce9228-69ae-11d9-bed3-505054503030": "auditprivilegeuse",
	"0cce9221-69ae-11d9-bed3-505054503030": "auditobjectaccess",
	"0cce922b-69ae-11d9-bed3-505054503030": "auditprocesstracking",
}

// auditWindowsDefaults : valeurs par défaut de Windows Server, relevées sur
// le lab (Windows Server 2022, build 20348, aucune GPO d'audit). « Services
// de certification » vaut « pas d'audit » d'origine (documentation Microsoft) :
// sur un serveur d'autorité, l'activation de l'audit de l'autorité la règle
// localement, ce que Rempart ne peut pas lire.
var auditWindowsDefaults = map[string]int{
	"0cce923f-69ae-11d9-bed3-505054503030": auS,  // Validation des informations d'identification
	"0cce9242-69ae-11d9-bed3-505054503030": auS,  // Service d'authentification Kerberos
	"0cce9240-69ae-11d9-bed3-505054503030": auS,  // Opérations de ticket de service Kerberos
	"0cce9235-69ae-11d9-bed3-505054503030": auS,  // Gestion des comptes d'utilisateurs
	"0cce9236-69ae-11d9-bed3-505054503030": auS,  // Gestion des comptes d'ordinateurs
	"0cce9237-69ae-11d9-bed3-505054503030": auS,  // Gestion des groupes de sécurité
	"0cce923a-69ae-11d9-bed3-505054503030": 0,    // Autres événements de gestion des comptes
	"0cce923b-69ae-11d9-bed3-505054503030": auS,  // Accès au service d'annuaire
	"0cce923c-69ae-11d9-bed3-505054503030": 0,    // Modification du service d'annuaire
	"0cce9215-69ae-11d9-bed3-505054503030": auSF, // Ouverture de session
	"0cce921b-69ae-11d9-bed3-505054503030": auS,  // Ouverture de session spéciale
	"0cce922f-69ae-11d9-bed3-505054503030": auS,  // Modification de la stratégie d'audit
	"0cce9228-69ae-11d9-bed3-505054503030": 0,    // Utilisation de privilèges sensibles
	"0cce9221-69ae-11d9-bed3-505054503030": 0,    // Services de certification
	"0cce922b-69ae-11d9-bed3-505054503030": 0,    // Création du processus
}

// valSCENoApplyLegacy : « Audit : forcer les paramètres de sous-catégorie de
// la stratégie d'audit à remplacer ceux de la catégorie » (clé Lsa).
const valSCENoApplyLegacy = "SCENoApplyLegacyAuditPolicy"

const auditDefaultOrigin = "défaut de Windows : aucune GPO ne la définit, réglage local non lisible à distance"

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
	// LegacyApplied : la stratégie d'audit de base des GPO est prise en
	// compte ; Defaulted : sous-catégories exigées sans GPO (défaut de
	// Windows retenu) (v1.9).
	LegacyApplied bool `json:"legacyApplied" expr:"legacyApplied"`
	Defaulted     int  `json:"defaulted" expr:"defaulted"`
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

// legacyAuditSetting cherche la valeur d'une catégorie d'audit de base.
func legacyAuditSetting(gpos []appliedGPO, category string) (setting, bool) {
	get := func(c *model.GPOContent) (int, bool) {
		v, ok := c.LegacyAudit[category]
		return v, ok
	}
	s, ok := fromGPOs(gpos, get, func(a, b int) bool { return bits.OnesCount(uint(a)) < bits.OnesCount(uint(b)) })
	if ok {
		s.origin += " (stratégie d'audit de base)"
	}
	return s, ok
}

// legacyAuditApplies dit si Windows applique la stratégie d'audit de base :
// sans stratégie avancée, ou si une GPO désactive explicitement le forçage
// des sous-catégories.
func legacyAuditApplies(gpos []appliedGPO) bool {
	advanced := false
	for _, a := range gpos {
		if a.gpo.Content != nil && len(a.gpo.Content.AuditPolicy) > 0 {
			advanced = true
		}
	}
	if !advanced {
		return true
	}
	force, ok := fromGPOs(gpos, registryValue(model.RegLsa, valSCENoApplyLegacy), func(a, b int) bool { return a < b })
	return ok && force.value == 0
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
		legacy := legacyAuditApplies(gpos)
		for _, role := range roles {
			reqs := dcAuditRequirements
			if role == AuditRoleCA {
				reqs = caAuditRequirements
			}
			p := AuditPolicy{Name: c.SAMAccountName, DNSHostName: c.DNSHostName, Role: role, Evaluated: evaluated,
				Checked: len(reqs), Missing: []string{}, LegacyApplied: legacy}
			for _, r := range reqs {
				var eff int
				var origin string
				if s, found := auditSetting(gpos, r.GUID); found {
					eff, origin = s.value, s.origin
				} else if s, found := legacyAuditSetting(gpos, auditCategoryOf[r.GUID]); legacy && found {
					eff, origin = s.value, s.origin
				} else {
					eff, origin = auditWindowsDefaults[r.GUID], auditDefaultOrigin
					p.Defaulted++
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
