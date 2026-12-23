// internal/enrich/gpogroups.go
//
// Groupes locaux imposés par les GPO (source smb_gpo_content) : groupes
// restreints (section [Group Membership] de GptTmpl.inf) et préférences
// « Groupes locaux » (Machine/Preferences/Groups/Groups.xml). Collection
// gpo_local_groups : un objet par GPO, par groupe visé et par mécanisme.
//
// Groupes suivis :
//
//   - rôle « admin » : Administrateurs (S-1-5-32-544), Opérateurs de
//     sauvegarde (551), Opérateurs de serveur (549), Opérateurs de compte
//     (548), Opérateurs d'impression (550), Administrateurs Hyper-V (578) ;
//     sur un contrôleur de domaine ce sont les groupes BUILTIN du domaine ;
//     les groupes Tier 0 du domaine (Admins du domaine…) quand la GPO
//     s'applique à un DC (le moteur de groupes restreints d'un DC écrit dans
//     l'annuaire) ;
//   - rôle « remote » : Utilisateurs du Bureau à distance (555), Utilisateurs
//     de gestion à distance (580, WinRM).
//
// Membres retenus : ceux qu'ajoute la GPO (« __Members », « __Memberof »,
// action ADD des préférences). « __Members » et « Supprimer tous les membres »
// remplacent en plus la liste existante (champ replace).
//
// Portée : celle de gporights.go (liens, blocage, appliqué, partie ordinateur
// désactivée). Le ciblage au niveau de l'élément des préférences n'est pas
// évalué : l'objet porte filtered et la portée calculée est un maximum.
//
// Les comptes locaux nommés sans domaine (Administrator, Administrateur,
// Guest, Invité…) désignent le compte local de chaque machine et sont
// écartés ; sur un DC, ce serait le compte Administrator du domaine, Tier 0.
package enrich

import (
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Mécanismes de la collection gpo_local_groups.
const (
	SourceRestrictedGroups = "restricted_groups"
	SourceGroupPreferences = "preferences"
)

// sidLocalAdministrators : groupe BUILTIN\Administrateurs.
const sidLocalAdministrators = "S-1-5-32-544"

// localGroupRoles : groupes BUILTIN suivis et leur rôle.
var localGroupRoles = map[string]string{
	"S-1-5-32-544": "admin",
	"S-1-5-32-548": "admin",
	"S-1-5-32-549": "admin",
	"S-1-5-32-550": "admin",
	"S-1-5-32-551": "admin",
	"S-1-5-32-578": "admin",
	"S-1-5-32-555": "remote",
	"S-1-5-32-580": "remote",
}

// builtinGroupNames : noms anglais et français des groupes suivis, tels
// qu'on les trouve dans les groupes restreints et les préférences
// (« Administrators (built-in) », « BUILTIN\Administrateurs »…).
var builtinGroupNames = map[string]string{
	"administrators":                     "S-1-5-32-544",
	"administrateurs":                    "S-1-5-32-544",
	"account operators":                  "S-1-5-32-548",
	"opérateurs de compte":               "S-1-5-32-548",
	"server operators":                   "S-1-5-32-549",
	"opérateurs de serveur":              "S-1-5-32-549",
	"print operators":                    "S-1-5-32-550",
	"opérateurs d'impression":            "S-1-5-32-550",
	"backup operators":                   "S-1-5-32-551",
	"opérateurs de sauvegarde":           "S-1-5-32-551",
	"hyper-v administrators":             "S-1-5-32-578",
	"administrateurs hyper-v":            "S-1-5-32-578",
	"remote desktop users":               "S-1-5-32-555",
	"utilisateurs du bureau à distance":  "S-1-5-32-555",
	"remote management users":            "S-1-5-32-580",
	"utilisateurs de gestion à distance": "S-1-5-32-580",
}

// localAccountNames : comptes locaux intégrés désignés sans domaine.
var localAccountNames = map[string]bool{
	"administrator": true, "administrateur": true, "guest": true, "invité": true,
	"defaultaccount": true, "wdagutilityaccount": true,
}

// GPOLocalGroup est l'appartenance à un groupe local imposée par une GPO.
type GPOLocalGroup struct {
	// Name : « GPO / groupe (mécanisme) », nom affiché dans les rapports.
	Name   string `json:"name" expr:"name"`
	GPO    string `json:"gpo" expr:"gpo"`
	GPODN  string `json:"gpoDn" expr:"gpoDn"`
	Source string `json:"source" expr:"source"`
	// SourceLabel : « groupes restreints » ou « préférences ».
	SourceLabel string `json:"sourceLabel" expr:"sourceLabel"`
	// File : fichier lu (GptTmpl.inf ou Groups.xml, relatif au dossier de la GPO).
	File string `json:"file" expr:"file"`
	// Group : groupe visé ; GroupSID : son SID ; Role : admin ou remote ;
	// DomainGroup : groupe du domaine (et non groupe local BUILTIN).
	Group       string `json:"group" expr:"group"`
	GroupSID    string `json:"groupSid" expr:"groupSid"`
	Role        string `json:"role" expr:"role"`
	DomainGroup bool   `json:"domainGroup" expr:"domainGroup"`
	// Replace : la GPO remplace la liste des membres (« __Members »,
	// « Supprimer tous les membres ») ; Filtered : ciblage au niveau de
	// l'élément (préférences), portée réelle possiblement plus étroite.
	Replace  bool `json:"replace" expr:"replace"`
	Filtered bool `json:"filtered" expr:"filtered"`
	// Members : principaux ajoutés (noms résolus).
	Members []string `json:"members" expr:"members"`
	// OutsideTier0 : membres ni Tier 0 ni SID de service ni comptes locaux
	// (un nom non résolu y figure, suivi de « (non résolu) »).
	OutsideTier0 []string `json:"outsideTier0" expr:"outsideTier0"`
	// OpenToAll : membres ouverts à tous (Everyone, Authenticated Users,
	// Utilisateurs du domaine…).
	OpenToAll []string `json:"openToAll" expr:"openToAll"`
	// Tier0Domain : membres Tier 0 du domaine (hors groupes BUILTIN).
	Tier0Domain []string `json:"tier0Domain" expr:"tier0Domain"`
	// BelowTier1 : membres résolus du domaine qui ne sont ni Tier 0 ni Tier 1
	// (vide si le Tier 1 n'est pas détecté).
	BelowTier1 []string `json:"belowTier1" expr:"belowTier1"`
	// Linked : au moins un lien actif ; Computers : ordinateurs atteints.
	Linked    bool `json:"linked" expr:"linked"`
	Computers int  `json:"computers" expr:"computers"`
	// Tier0Hosts : DC et ordinateurs Tier 0 atteints ; Tier1Hosts : ordinateurs
	// Tier 1 ; OtherHosts : ordinateurs hors Tier 0 (Tier 1 compris). Noms
	// triés, 20 au plus ; les compteurs donnent le total.
	Tier0Hosts        []string `json:"tier0Hosts" expr:"tier0Hosts"`
	DomainControllers int      `json:"domainControllers" expr:"domainControllers"`
	Tier1Hosts        []string `json:"tier1Hosts" expr:"tier1Hosts"`
	Tier1HostsCount   int      `json:"tier1HostsCount" expr:"tier1HostsCount"`
	OtherHosts        []string `json:"otherHosts" expr:"otherHosts"`
	OtherHostsCount   int      `json:"otherHostsCount" expr:"otherHostsCount"`

	// admins et hosts alimentent le graphe d'attaque (hops.go) : membres
	// résolus ajoutés au groupe Administrateurs local et ordinateurs atteints.
	admins []string
	hosts  []*Computer
}

// localGroupTarget décrit le groupe visé par une ligne de GPO.
type localGroupTarget struct {
	name, sid, role string
	domain          bool
}

// trusteeResolver résout les principaux des GPO dans l'annuaire.
type trusteeResolver struct {
	d      *Directory
	byName map[string]*Principal
}

func newTrusteeResolver(snap *model.Snapshot, d *Directory) *trusteeResolver {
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
	return &trusteeResolver{d: d, byName: byName}
}

// cleanGroupName retire « BUILTIN\ », « %…%\ » et le suffixe « (built-in) ».
func cleanGroupName(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		s = s[i+1:]
	}
	l := strings.ToLower(s)
	for _, suf := range []string{" (built-in)", " (intégré)", " (integre)"} {
		if strings.HasSuffix(l, suf) {
			return strings.TrimSpace(s[:len(s)-len(suf)])
		}
	}
	return s
}

// target identifie le groupe visé (SID « *S-… » ou nom). ok vaut faux pour
// un groupe non suivi.
func (tr *trusteeResolver) target(raw, sidHint string) (localGroupTarget, bool) {
	sid := strings.ToUpper(strings.TrimSpace(sidHint))
	raw = strings.TrimSpace(raw)
	if sid == "" && strings.HasPrefix(raw, "*") {
		sid = strings.ToUpper(raw[1:])
	}
	if sid == "" {
		if s, ok := builtinGroupNames[strings.ToLower(cleanGroupName(raw))]; ok {
			sid = s
		} else if p := tr.byName[accountKey(raw)]; p != nil {
			sid = p.SID
		} else if p := tr.byName[strings.ToLower(cleanGroupName(raw))]; p != nil {
			sid = p.SID
		}
	}
	if sid == "" {
		return localGroupTarget{}, false
	}
	if role, ok := localGroupRoles[sid]; ok {
		name := wellKnownNames[sid]
		if s, err := winsec.ParseSIDString(sid); err == nil {
			if p := tr.d.Lookup(s); p.Kind != KindUnknown {
				name = p.Name
			}
		}
		if name == "" {
			name = cleanGroupName(raw)
		}
		return localGroupTarget{name: name, sid: sid, role: role}, true
	}
	// Groupe Tier 0 du domaine : modifié par les GPO appliquées aux DC.
	s, err := winsec.ParseSIDString(sid)
	if err != nil || strings.HasPrefix(sid, "S-1-5-32-") {
		return localGroupTarget{}, false
	}
	p := tr.d.Lookup(s)
	if !p.Privileged || p.Kind == KindUser || p.Kind == KindComputer {
		return localGroupTarget{}, false
	}
	return localGroupTarget{name: p.Name, sid: sid, role: "admin", domain: true}, true
}

// member résout un membre ajouté. local vaut vrai pour un compte local
// intégré nommé sans domaine.
func (tr *trusteeResolver) member(name, sid string) (t resolvedTrustee, local bool) {
	name = strings.TrimSpace(name)
	if sid != "" {
		if s, err := winsec.ParseSIDString(sid); err == nil {
			if p := tr.d.Lookup(s); p.Kind != KindUnknown || isServiceSID(p.SID) || p.Privileged || p.LowPrivileged || name == "" {
				return tr.d.resolveTrustee("*"+p.SID, tr.byName), false
			}
		}
	}
	if !strings.HasPrefix(name, "*") && !strings.ContainsAny(name, `\@`) && localAccountNames[strings.ToLower(name)] {
		return resolvedTrustee{name: name + " (compte local)"}, true
	}
	return tr.d.resolveTrustee(stripGPPVariables(name), tr.byName), false
}

// stripGPPVariables remplace « %DomainName%\x » ou « %ComputerName%\x » par « x ».
func stripGPPVariables(s string) string {
	if strings.HasPrefix(s, "%") {
		if i := strings.Index(s, `%\`); i > 0 {
			return s[i+2:]
		}
	}
	return s
}

// hostScope répartit les ordinateurs atteints par tier.
type hostScope struct {
	computers, dcs, t1Count, otherCount int
	t0, t1, other                       []string
}

func scopeOf(hosts []*Computer, dcOnly bool) hostScope {
	var s hostScope
	for _, c := range hosts {
		if dcOnly && !c.DomainController {
			continue
		}
		s.computers++
		if c.DomainController {
			s.dcs++
		}
		switch {
		case c.Tier == Tier0 || c.DomainController:
			s.t0 = append(s.t0, c.SAMAccountName)
		case c.Tier == Tier1:
			s.t1 = append(s.t1, c.SAMAccountName)
			s.other = append(s.other, c.SAMAccountName)
		default:
			s.other = append(s.other, c.SAMAccountName)
		}
	}
	s.t1Count, s.otherCount = len(s.t1), len(s.other)
	for _, l := range []*[]string{&s.t0, &s.t1, &s.other} {
		sort.Strings(*l)
		if len(*l) > maxHosts {
			*l = (*l)[:maxHosts]
		}
	}
	return s
}

// principalTier renvoie le tier d'un principal résolu : 0 (privilégié), 1 ou
// 2 d'après son UO de tiering, -1 sinon.
func principalTier(d *Directory, t *Tiering, rt resolvedTrustee) int {
	if rt.privileged {
		return 0
	}
	if t == nil || rt.sid == "" {
		return -1
	}
	s, err := winsec.ParseSIDString(rt.sid)
	if err != nil {
		return -1
	}
	if p := d.Lookup(s); p.DN != "" {
		return t.tierOfDN(p.DN)
	}
	return -1
}

// localGroupEntry accumule un objet de la collection avant sa finalisation.
type localGroupEntry struct {
	key     string
	target  localGroupTarget
	source  string
	file    string
	replace bool
	filter  bool
	members []string // bruts : « *SID » ou nom ; SID éventuel séparé par \x00
}

// enrichGPOLocalGroups construit la collection gpo_local_groups. computers
// doit porter le tier (applyTiers déjà appliqué).
func enrichGPOLocalGroups(snap *model.Snapshot, d *Directory, t *Tiering, computers []Computer) []GPOLocalGroup {
	out := []GPOLocalGroup{}
	cs := snap.Containers
	if cs == nil {
		return out
	}
	tr := newTrusteeResolver(snap, d)
	scope := gpoComputerScope(cs, snap.Domain.DN, computers)
	linked := linkedGPOs(cs)
	tier1 := t.Tier1Available()
	const secedit = "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf"
	for _, g := range cs.GPOs {
		c := g.Content
		if c == nil || (len(c.RestrictedGroups) == 0 && len(c.LocalGroups) == 0) {
			continue
		}
		gname := g.DisplayName
		if gname == "" {
			gname = g.Name
		}
		var entries []*localGroupEntry
		index := map[string]*localGroupEntry{}
		get := func(tg localGroupTarget, source, file string) *localGroupEntry {
			k := source + "|" + tg.sid
			if e := index[k]; e != nil {
				return e
			}
			e := &localGroupEntry{key: k, target: tg, source: source, file: file}
			index[k] = e
			entries = append(entries, e)
			return e
		}

		// Groupes restreints : « G__Members » (G suivi) puis « X__Memberof » (cibles suivies).
		for _, rg := range c.RestrictedGroups {
			if tg, ok := tr.target(rg.Group, ""); ok && rg.MembersSet {
				e := get(tg, SourceRestrictedGroups, secedit)
				e.replace = true
				e.members = append(e.members, rg.Members...)
			}
			for _, of := range rg.MemberOf {
				if tg, ok := tr.target(of, ""); ok {
					e := get(tg, SourceRestrictedGroups, secedit)
					e.members = append(e.members, rg.Group)
				}
			}
		}
		// Préférences : éléments actifs, ni suppression du groupe.
		for _, lg := range c.LocalGroups {
			if lg.Disabled || lg.Action == "D" {
				continue
			}
			raw := lg.GroupName
			if raw == "" {
				raw = lg.Name
			}
			tg, ok := tr.target(raw, lg.GroupSID)
			if !ok {
				continue
			}
			e := get(tg, SourceGroupPreferences, lg.File)
			e.replace = e.replace || lg.DeleteAllUsers || lg.DeleteAllGroups
			e.filter = e.filter || lg.Filtered
			for _, m := range lg.Members {
				if m.Action == "REMOVE" {
					continue
				}
				e.members = append(e.members, m.Name+"\x00"+m.SID)
			}
		}

		hosts := scope[strings.ToLower(g.DN)]
		for _, e := range entries {
			hs := scopeOf(hosts, e.target.domain)
			label := "groupes restreints"
			if e.source == SourceGroupPreferences {
				label = "préférences"
			}
			o := GPOLocalGroup{
				Name: gname + " / " + e.target.name + " (" + label + ")", GPO: gname, GPODN: g.DN,
				Source: e.source, SourceLabel: label, File: e.file, Group: e.target.name, GroupSID: e.target.sid, Role: e.target.role,
				DomainGroup: e.target.domain, Replace: e.replace, Filtered: e.filter,
				Members: []string{}, OutsideTier0: []string{}, OpenToAll: []string{}, Tier0Domain: []string{}, BelowTier1: []string{},
				Linked: linked[strings.ToLower(g.DN)], Computers: hs.computers,
				Tier0Hosts: nonNilStrings(hs.t0), DomainControllers: hs.dcs,
				Tier1Hosts: nonNilStrings(hs.t1), Tier1HostsCount: hs.t1Count,
				OtherHosts: nonNilStrings(hs.other), OtherHostsCount: hs.otherCount,
			}
			seen := map[string]bool{}
			for _, raw := range e.members {
				name, sid, _ := strings.Cut(raw, "\x00")
				rt, local := tr.member(name, sid)
				if seen[rt.name] {
					continue
				}
				seen[rt.name] = true
				o.Members = append(o.Members, rt.name)
				if local || rt.service {
					continue
				}
				if e.target.sid == sidLocalAdministrators && rt.resolved && rt.sid != "" {
					o.admins = append(o.admins, rt.sid)
					o.hosts = hosts
				}
				if !rt.privileged {
					o.OutsideTier0 = append(o.OutsideTier0, rt.name)
				}
				if rt.broad {
					o.OpenToAll = append(o.OpenToAll, rt.name)
				}
				if rt.privileged && !rt.builtin && rt.resolved {
					o.Tier0Domain = append(o.Tier0Domain, rt.name)
				}
				if tier1 && rt.resolved && !rt.builtin && !rt.broad {
					if tt := principalTier(d, t, rt); tt != 0 && tt != 1 {
						o.BelowTier1 = append(o.BelowTier1, rt.name)
					}
				}
			}
			out = append(out, o)
		}
	}
	return out
}

// groupSettingsRead compte les GPO dont le modèle de sécurité ou les
// préférences de groupes ont été lus : objets examinés par gpo_local_groups.
func groupSettingsRead(snap *model.Snapshot) int {
	n := 0
	if snap.Containers != nil {
		for _, g := range snap.Containers.GPOs {
			if g.Content != nil && (g.Content.SecurityTemplate || len(g.Content.LocalGroups) > 0) {
				n++
			}
		}
	}
	return n
}
