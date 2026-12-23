// internal/enrich/gporights.go
//
// Droits d'utilisateur accordés par les GPO (section [Privilege Rights] de
// GptTmpl.inf, source smb_gpo_content) : collection gpo_user_rights, un objet
// par GPO et par droit accordé.
//
// Portée : ordinateurs où la GPO s'applique d'après ses liens (UO et racine du
// domaine ; liens désactivés, blocage d'héritage, liens appliqués et partie
// ordinateur désactivée pris en compte ; les liens de site et le filtrage de
// sécurité ou WMI ne sont pas évalués).
//
// Principaux : un « *SID » est résolu dans l'annuaire ; un nom l'est par
// sAMAccountName (avec ou sans « DOMAINE\ ») ou par nom bien connu. Les SID
// de service (SYSTEM, LOCAL SERVICE, NETWORK SERVICE, SERVICE, NT SERVICE\*,
// IIS_IUSRS et pools IIS, machines virtuelles, Window Manager…) détiennent ces droits par
// conception et ne sont jamais signalés. Les groupes BUILTIN (S-1-5-32-*)
// désignent les groupes locaux sur un serveur membre : ils ne comptent comme
// Tier 0 que sur les contrôleurs de domaine.
package enrich

import (
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// dangerousRights : privilèges qui donnent le contrôle de la machine (et du
// domaine sur un DC), ou la lecture de tous ses secrets.
var dangerousRights = map[string]string{
	"SeDebugPrivilege":                          "Déboguer des programmes",
	"SeTcbPrivilege":                            "Agir en tant que partie du système d'exploitation",
	"SeBackupPrivilege":                         "Sauvegarder des fichiers et des répertoires",
	"SeRestorePrivilege":                        "Restaurer des fichiers et des répertoires",
	"SeTakeOwnershipPrivilege":                  "Prendre possession de fichiers ou d'autres objets",
	"SeLoadDriverPrivilege":                     "Charger et décharger des pilotes de périphériques",
	"SeImpersonatePrivilege":                    "Emprunter l'identité d'un client après l'authentification",
	"SeAssignPrimaryTokenPrivilege":             "Remplacer un jeton de niveau processus",
	"SeCreateTokenPrivilege":                    "Créer un objet-jeton",
	"SeManageVolumePrivilege":                   "Effectuer les tâches de maintenance de volume",
	"SeSecurityPrivilege":                       "Gérer le journal d'audit et de sécurité",
	"SeSystemEnvironmentPrivilege":              "Modifier les valeurs de l'environnement du microprogramme",
	"SeRelabelPrivilege":                        "Modifier l'étiquette d'un objet",
	"SeTrustedCredManAccessPrivilege":           "Accéder au gestionnaire d'informations d'identification en tant qu'appelant approuvé",
	"SeEnableDelegationPrivilege":               "Permettre à des comptes d'être approuvés pour la délégation",
	"SeSyncAgentPrivilege":                      "Synchroniser les données du service d'annuaire",
	"SeCreateSymbolicLinkPrivilege":             "", // non dangereux seul : ignoré (libellé vide)
	"SeIncreaseQuotaPrivilege":                  "",
	"SeCreateGlobalPrivilege":                   "",
	"SeIncreaseBasePriorityPrivilege":           "",
	"SeRemoteShutdownPrivilege":                 "",
	"SeShutdownPrivilege":                       "",
	"SeSystemtimePrivilege":                     "",
	"SeTimeZonePrivilege":                       "",
	"SeChangeNotifyPrivilege":                   "",
	"SeUndockPrivilege":                         "",
	"SeIncreaseWorkingSetPrivilege":             "",
	"SeProfileSingleProcessPrivilege":           "",
	"SeSystemProfilePrivilege":                  "",
	"SeCreatePagefilePrivilege":                 "",
	"SeCreatePermanentPrivilege":                "",
	"SeLockMemoryPrivilege":                     "",
	"SeAuditPrivilege":                          "",
	"SeMachineAccountPrivilege":                 "",
	"SeDelegateSessionUserImpersonatePrivilege": "",
}

// logonRights : droits d'ouverture de session qui exposent les secrets du
// compte sur la machine (mot de passe en secret LSA pour un service ou une
// tâche, identifiants en mémoire pour une session interactive ou RDP).
var logonRights = map[string]string{
	"SeServiceLogonRight":           "Ouvrir une session en tant que service",
	"SeBatchLogonRight":             "Ouvrir une session en tant que tâche",
	"SeInteractiveLogonRight":       "Permettre l'ouverture d'une session locale",
	"SeRemoteInteractiveLogonRight": "Autoriser l'ouverture de session par les services Bureau à distance",
}

// rightLabel renvoie le libellé français d'un droit (ou son nom).
func rightLabel(r string) string {
	if l := dangerousRights[r]; l != "" {
		return l
	}
	if l := logonRights[r]; l != "" {
		return l
	}
	return r
}

// isServiceSID : SID de service ou du système, titulaires légitimes.
func isServiceSID(s string) bool {
	switch s {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-6", "S-1-5-17", "S-1-5-32-568": // … IUSR, IIS_IUSRS
		return true
	}
	for _, p := range []string{"S-1-5-80-", "S-1-5-82-", "S-1-5-83-", "S-1-5-90-", "S-1-5-96-", "S-1-5-99-"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// GPOUserRight est un droit d'utilisateur accordé par une GPO.
type GPOUserRight struct {
	// Name : « GPO / droit », nom affiché dans les rapports.
	Name       string `json:"name" expr:"name"`
	GPO        string `json:"gpo" expr:"gpo"`
	GPODN      string `json:"gpoDn" expr:"gpoDn"`
	Right      string `json:"right" expr:"right"`
	RightLabel string `json:"rightLabel" expr:"rightLabel"`
	// Dangerous : privilège qui donne le contrôle de la machine ;
	// LogonRight : droit d'ouverture de session (service, tâche, locale, RDP).
	Dangerous  bool `json:"dangerous" expr:"dangerous"`
	LogonRight bool `json:"logonRight" expr:"logonRight"`
	// Trustees : principaux à qui le droit est accordé (noms résolus).
	Trustees []string `json:"trustees" expr:"trustees"`
	// OutsideTier0 : principaux qui ne sont ni Tier 0 (en comptant les groupes
	// BUILTIN, la GPO étant lue pour un DC) ni des SID de service. Un nom non
	// résolu y figure, suivi de « (non résolu) ».
	OutsideTier0 []string `json:"outsideTier0" expr:"outsideTier0"`
	// OpenToAll : principaux ouverts à tous (Everyone, Authenticated Users,
	// Domain Users, Users…).
	OpenToAll []string `json:"openToAll" expr:"openToAll"`
	// Tier0Domain : principaux Tier 0 du domaine (hors groupes BUILTIN, qui
	// sont locaux sur un serveur membre).
	Tier0Domain []string `json:"tier0Domain" expr:"tier0Domain"`
	// Linked : au moins un lien actif ; Computers : ordinateurs atteints.
	Linked    bool `json:"linked" expr:"linked"`
	Computers int  `json:"computers" expr:"computers"`
	// Tier0Hosts : DC et autres ordinateurs Tier 0 atteints ; OtherHosts :
	// ordinateurs atteints hors Tier 0 (noms, triés, 20 au plus chacun).
	Tier0Hosts        []string `json:"tier0Hosts" expr:"tier0Hosts"`
	DomainControllers int      `json:"domainControllers" expr:"domainControllers"`
	OtherHosts        []string `json:"otherHosts" expr:"otherHosts"`
	OtherHostsCount   int      `json:"otherHostsCount" expr:"otherHostsCount"`
}

const maxHosts = 20

// gpoComputerScope renvoie, pour chaque GPO (DN en minuscules), les
// ordinateurs où sa partie ordinateur s'applique.
func gpoComputerScope(cs *model.Containers, domainDN string, computers []Computer) map[string][]*Computer {
	type info struct {
		links  []model.GPOLink
		blocks bool
	}
	infos := map[string]info{}
	for _, c := range cs.Items {
		infos[strings.ToLower(c.DN)] = info{links: model.ParseGPLink(c.GPLink), blocks: c.BlocksInheritance()}
	}
	flags := map[string]int{}
	for _, g := range cs.GPOs {
		flags[strings.ToLower(g.DN)] = g.Flags
	}
	dom := strings.ToLower(domainDN)
	out := map[string][]*Computer{}
	for i := range computers {
		c := &computers[i]
		seen := map[string]bool{}
		blocked := false
		for cur := parentDN(c.DistinguishedName); cur != ""; cur = parentDN(cur) {
			key := strings.ToLower(cur)
			in, ok := infos[key]
			if ok {
				for _, l := range in.links {
					lk := strings.ToLower(l.DN)
					f, known := flags[lk]
					if !known || l.Disabled || (blocked && !l.Enforced) || seen[lk] || f&model.GPOFlagComputerDisabled != 0 {
						continue
					}
					seen[lk] = true
					out[lk] = append(out[lk], c)
				}
				if in.blocks {
					blocked = true
				}
			}
			if key == dom {
				break
			}
		}
	}
	return out
}

// resolvedTrustee décrit un principal d'une ligne [Privilege Rights].
type resolvedTrustee struct {
	name       string
	sid        string
	resolved   bool
	privileged bool
	broad      bool
	builtin    bool
	service    bool
}

func (d *Directory) resolveTrustee(raw string, byName map[string]*Principal) resolvedTrustee {
	if strings.HasPrefix(raw, "*") {
		sid, err := winsec.ParseSIDString(raw[1:])
		if err != nil {
			return resolvedTrustee{name: raw + " (non résolu)"}
		}
		p := d.Lookup(sid)
		s := p.SID
		return resolvedTrustee{name: p.Name, sid: s, resolved: p.Kind != KindUnknown || isServiceSID(s),
			privileged: p.Privileged, broad: p.LowPrivileged,
			builtin: strings.HasPrefix(s, "S-1-5-32-"), service: isServiceSID(s)}
	}
	if p := byName[accountKey(raw)]; p != nil {
		return resolvedTrustee{name: p.Name, sid: p.SID, resolved: true, privileged: p.Privileged, broad: p.LowPrivileged,
			builtin: strings.HasPrefix(p.SID, "S-1-5-32-"), service: isServiceSID(p.SID)}
	}
	if p := byName[strings.ToLower(strings.TrimSpace(raw))]; p != nil {
		return resolvedTrustee{name: p.Name, sid: p.SID, resolved: true, privileged: p.Privileged, broad: p.LowPrivileged,
			builtin: strings.HasPrefix(p.SID, "S-1-5-32-"), service: isServiceSID(p.SID)}
	}
	return resolvedTrustee{name: raw + " (non résolu)"}
}

// enrichGPOUserRights construit la collection gpo_user_rights. computers doit
// porter le tier (applyTiers déjà appliqué).
func enrichGPOUserRights(snap *model.Snapshot, d *Directory, computers []Computer) []GPOUserRight {
	out := []GPOUserRight{}
	cs := snap.Containers
	if cs == nil {
		return out
	}
	byName := map[string]*Principal{}
	for _, p := range d.Principals() {
		if p.Kind == KindUnknown {
			continue
		}
		byName[strings.ToLower(p.Name)] = p
	}
	for _, u := range snap.Users {
		byName[strings.ToLower(u.SAMAccountName)] = d.Lookup(u.SID)
	}
	for _, g := range snap.Groups {
		byName[strings.ToLower(g.SAMAccountName)] = d.Lookup(g.SID)
	}
	for _, c := range snap.Computers {
		byName[strings.ToLower(c.SAMAccountName)] = d.Lookup(c.SID)
	}
	scope := gpoComputerScope(cs, snap.Domain.DN, computers)
	linked := linkedGPOs(cs)
	for _, g := range cs.GPOs {
		if g.Content == nil || len(g.Content.UserRights) == 0 {
			continue
		}
		name := g.DisplayName
		if name == "" {
			name = g.Name
		}
		hosts := scope[strings.ToLower(g.DN)]
		var t0, other []string
		dcs := 0
		for _, c := range hosts {
			if c.DomainController {
				dcs++
			}
			if c.Tier == Tier0 || c.DomainController {
				t0 = append(t0, c.SAMAccountName)
			} else {
				other = append(other, c.SAMAccountName)
			}
		}
		sort.Strings(t0)
		sort.Strings(other)
		otherCount := len(other)
		if len(t0) > maxHosts {
			t0 = t0[:maxHosts]
		}
		if len(other) > maxHosts {
			other = other[:maxHosts]
		}
		for _, ur := range g.Content.UserRights {
			_, dangerous := dangerousRights[ur.Right]
			dangerous = dangerous && dangerousRights[ur.Right] != ""
			_, logon := logonRights[ur.Right]
			if !dangerous && !logon {
				continue
			}
			e := GPOUserRight{
				Name: name + " / " + ur.Right, GPO: name, GPODN: g.DN, Right: ur.Right, RightLabel: rightLabel(ur.Right),
				Dangerous: dangerous, LogonRight: logon,
				Trustees: []string{}, OutsideTier0: []string{}, OpenToAll: []string{}, Tier0Domain: []string{},
				Linked: linked[strings.ToLower(g.DN)], Computers: len(hosts),
				Tier0Hosts: nonNilStrings(t0), DomainControllers: dcs, OtherHosts: nonNilStrings(other), OtherHostsCount: otherCount,
			}
			for _, raw := range ur.Trustees {
				t := d.resolveTrustee(raw, byName)
				e.Trustees = append(e.Trustees, t.name)
				if t.service {
					continue
				}
				if !t.privileged {
					e.OutsideTier0 = append(e.OutsideTier0, t.name)
				}
				if t.broad {
					e.OpenToAll = append(e.OpenToAll, t.name)
				}
				if t.privileged && !t.builtin && t.resolved {
					e.Tier0Domain = append(e.Tier0Domain, t.name)
				}
			}
			out = append(out, e)
		}
	}
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
