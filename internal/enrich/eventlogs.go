// internal/enrich/eventlogs.go
//
// Journaux et traçabilité des contrôleurs de domaine (collection
// dc_event_logs, v2.0-beta.3) : un objet par DC actif, à partir du registre
// du DC (source rpc_dc_registry) :
//
//   - taille du journal Sécurité : la stratégie (en Ko) l'emporte sur le
//     réglage du service EventLog (en octets) ; une valeur absente des deux
//     reste « inconnue » (le défaut de Windows varie selon la version) et
//     n'est jamais comptée comme insuffisante ;
//   - audit de la ligne de commande des processus (événement 4688) ;
//   - journalisation des blocs de script PowerShell (événement 4104) ;
//   - transfert d'événements natif (abonnement WEF) : un agent tiers
//     (Splunk, Elastic, Wazuh…) n'est pas détectable ici.
//
// Un snapshot collecté avant la v2.0-beta.3 ne contient pas ces valeurs
// (LogsRead faux) : la collection est alors non évaluée, pas en défaut.
package enrich

import (
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// MinSecurityLogMB est la taille minimale recommandée du journal Sécurité
// d'un contrôleur de domaine (Mo).
const MinSecurityLogMB = 1024

// DCEventLog décrit la traçabilité d'un contrôleur de domaine.
type DCEventLog struct {
	Name        string `json:"name" expr:"name"`
	DNSHostName string `json:"dnsHostName" expr:"dnsHostName"`
	// RegistryRead : registre lu avec les valeurs de journalisation.
	RegistryRead bool `json:"registryRead" expr:"registryRead"`
	// SecLogSizeMB : taille maximale du journal Sécurité en Mo, -1 si inconnue.
	SecLogSizeMB     int    `json:"secLogSizeMb" expr:"secLogSizeMb"`
	SecLogSizeOrigin string `json:"secLogSizeOrigin" expr:"secLogSizeOrigin"`
	// SecLogNeverOverwrite : rétention « ne jamais écraser » (le journal plein
	// bloque ou perd les nouveaux événements selon la configuration).
	SecLogNeverOverwrite bool `json:"secLogNeverOverwrite" expr:"secLogNeverOverwrite"`
	CmdLineAudit         bool `json:"cmdLineAudit" expr:"cmdLineAudit"`
	ScriptBlockLogging   bool `json:"scriptBlockLogging" expr:"scriptBlockLogging"`
	EventForwarding      bool `json:"eventForwarding" expr:"eventForwarding"`
	// Subscriptions : nombre de serveurs d'abonnement WEF configurés.
	Subscriptions int `json:"subscriptions" expr:"subscriptions"`
}

func enrichDCEventLogs(snap *model.Snapshot, computers []Computer) []DCEventLog {
	out := []DCEventLog{}
	regs := map[string]*model.DCRegistry{}
	for i := range snap.DCRegistry {
		regs[strings.ToLower(snap.DCRegistry[i].Account)] = &snap.DCRegistry[i]
	}
	for _, c := range computers {
		if !c.DomainController || !c.Enabled {
			continue
		}
		e := DCEventLog{Name: c.SAMAccountName, DNSHostName: c.DNSHostName, SecLogSizeMB: -1}
		reg := regs[strings.ToLower(c.SAMAccountName)]
		if reg != nil && reg.Error == "" && reg.LogsRead {
			e.RegistryRead = true
			switch {
			case reg.SecLogMaxSizePolicy != nil:
				e.SecLogSizeMB = int(uint64(*reg.SecLogMaxSizePolicy) / 1024)
				e.SecLogSizeOrigin = "stratégie (GPO)"
			case reg.SecLogMaxSize != nil:
				e.SecLogSizeMB = int(uint64(*reg.SecLogMaxSize) / (1024 * 1024))
				e.SecLogSizeOrigin = "service EventLog"
			default:
				e.SecLogSizeOrigin = "non lue"
			}
			e.SecLogNeverOverwrite = reg.SecLogRetention != nil && *reg.SecLogRetention == 0xFFFFFFFF
			e.CmdLineAudit = reg.CmdLineAudit != nil && *reg.CmdLineAudit == 1
			e.ScriptBlockLogging = reg.ScriptBlockLogging != nil && *reg.ScriptBlockLogging == 1
			e.Subscriptions = reg.EventForwarding
			e.EventForwarding = reg.EventForwarding > 0
		}
		out = append(out, e)
	}
	return out
}

// dcEventLogsUnavailable explique pourquoi dc_event_logs ne peut pas être
// évaluée, ou renvoie "".
func dcEventLogsUnavailable(snap *model.Snapshot) string {
	if !snap.Meta.HasSource(model.SourceRPCDCRegistry) {
		return "le registre des contrôleurs de domaine (rpc_dc_registry) n'a pas été collecté : relancer la collecte sous Windows avec --auth sspi"
	}
	for _, r := range snap.DCRegistry {
		if r.Error == "" && r.LogsRead {
			return ""
		}
	}
	return "le snapshot ne contient pas les valeurs de journalisation (collecté avant la v2.0-beta.3, ou registre illisible) : relancer la collecte"
}
