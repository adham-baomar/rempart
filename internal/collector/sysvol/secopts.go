// internal/collector/sysvol/secopts.go
//
// Options de sécurité et services d'un modèle de sécurité (GptTmpl.inf) :
//
//	[Registry Values]
//	MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity=4,2
//	[Service General Setting]
//	"Spooler",4,"D:AR(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)…"
//
// Le type d'une valeur de registre suit REG_* (1 chaîne, 3 binaire, 4 DWORD,
// 7 multichaîne) ; le type de démarrage d'un service : 2 automatique,
// 3 manuel, 4 désactivé.
package sysvol

import (
	"strconv"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// iniSections renvoie les lignes utiles (sans commentaires) de chaque section,
// sous le nom de section en minuscules.
func iniSections(text string) map[string][]string {
	out := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			cur = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if cur != "" {
			out[cur] = append(out[cur], line)
		}
	}
	return out
}

// parseRegistryValues lit la section [Registry Values] (partie MACHINE).
func parseRegistryValues(text string) []model.RegistryValue {
	var out []model.RegistryValue
	for _, line := range iniSections(text)["registry values"] {
		key, rest, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"`)
		const prefix = `machine\`
		if !strings.HasPrefix(strings.ToLower(key), prefix) || len(key) == len(prefix) {
			continue
		}
		typ, val, _ := strings.Cut(rest, ",")
		t, err := strconv.Atoi(strings.TrimSpace(typ))
		if err != nil {
			continue
		}
		out = append(out, model.RegistryValue{Key: key[len(prefix):], Type: t, Value: strings.Trim(strings.TrimSpace(val), `"`)})
	}
	return out
}

// parseServices lit la section [Service General Setting].
func parseServices(text string) []model.ServiceSetting {
	var out []model.ServiceSetting
	for _, line := range iniSections(text)["service general setting"] {
		parts := strings.SplitN(line, ",", 3)
		if len(parts) < 2 {
			continue
		}
		name := strings.Trim(strings.TrimSpace(parts[0]), `"`)
		start, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if name == "" || err != nil {
			continue
		}
		out = append(out, model.ServiceSetting{Name: name, Start: start})
	}
	return out
}

// parseKerberosPolicy lit la section [Kerberos Policy] :
//
//	MaxTicketAge = 10
//	MaxRenewAge = 7
//	MaxServiceAge = 600
//	MaxClockSkew = 5
//
// Renvoie nil si la section est absente ou ne définit aucune de ces valeurs.
func parseKerberosPolicy(text string) *model.KerberosPolicy {
	var kp model.KerberosPolicy
	found := false
	for _, line := range iniSections(text)["kerberos policy"] {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 {
			continue
		}
		var dst **int
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "maxticketage":
			dst = &kp.MaxTicketAge
		case "maxrenewage":
			dst = &kp.MaxRenewAge
		case "maxserviceage":
			dst = &kp.MaxServiceAge
		case "maxclockskew":
			dst = &kp.MaxClockSkew
		default:
			continue
		}
		*dst, found = &n, true
	}
	if !found {
		return nil
	}
	return &kp
}

// legacyAuditCategories : clés de la section [Event Audit] (stratégie
// d'audit de base, une valeur par catégorie).
var legacyAuditCategories = map[string]bool{
	"auditsystemevents": true, "auditlogonevents": true, "auditobjectaccess": true,
	"auditprivilegeuse": true, "auditpolicychange": true, "auditaccountmanage": true,
	"auditprocesstracking": true, "auditdsaccess": true, "auditaccountlogon": true,
}

// parseEventAudit lit la section [Event Audit] :
//
//	AuditLogonEvents = 3
//
// 0 pas d'audit, 1 réussite, 2 échec, 3 réussite et échec. Renvoie nil si la
// section est absente ou ne définit aucune catégorie connue.
func parseEventAudit(text string) map[string]int {
	var out map[string]int
	for _, line := range iniSections(text)["event audit"] {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if !legacyAuditCategories[k] || err != nil || n < 0 || n > 3 {
			continue
		}
		if out == nil {
			out = map[string]int{}
		}
		out[k] = n
	}
	return out
}
