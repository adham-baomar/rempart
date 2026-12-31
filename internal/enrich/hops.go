// internal/enrich/hops.go
//
// Chemins d'attaque multi-sauts vers le Tier 0 (collection attack_paths,
// v2.0-beta). Le graphe des chemins de contrôle (paths.go : droits ACL,
// appartenances, héritage, GPO) est complété par des arêtes qui ne viennent
// pas d'une ACL :
//
//   - RBCD : un principal listé dans msDS-AllowedToActOnBehalfOfOtherIdentity
//     d'un compte obtient, par S4U2Proxy, un ticket au nom de n'importe quel
//     utilisateur non protégé auprès de ce compte ;
//   - délégation contrainte : un compte avec msDS-AllowedToDelegateTo agit au
//     nom d'un utilisateur auprès de l'hôte du SPN (le nom de service est
//     modifiable dans le ticket). Sans transition de protocole l'arête est
//     conditionnelle (il faut un ticket de service de l'utilisateur) ;
//   - délégation non contrainte : un hôte (hors DC) qui reçoit le TGT d'un DC
//     contraint à s'authentifier (coercition) obtient son identité. Certaine
//     si une interface de coercition est exposée (--rpc-coercion-probe),
//     conditionnelle sinon ;
//   - administrateur local : un principal ajouté par GPO au groupe
//     Administrateurs d'un ordinateur (hors DC) en prend le contrôle, donc de
//     son compte ; un ordinateur du Tier 0 est une cible. Conditionnelle si la
//     préférence est ciblée au niveau de l'élément (v2.1) ;
//   - AD CS : un principal qui peut obtenir un certificat d'authentification
//     au nom d'un autre compte (ESC1, ESC6) ou d'un agent d'inscription
//     (ESC2/ESC3, conditionnel), qui peut modifier un modèle (ESC4) ou
//     administrer l'autorité (ESC5, ESC7) prend le contrôle du domaine.
//
// Le calcul est celui de paths.go, fait deux fois : sur les arêtes certaines
// seules, puis sur toutes. Un chemin n'est retenu que s'il utilise au moins
// une arête de ces techniques : les chemins ACL purs restent dans
// control_paths, dont le résultat n'est pas modifié. Un chemin qui ne tient
// que par une arête conditionnelle est marqué conditional : il est affiché
// mais ne compte pas dans le score (règles RMP-ACL-022 et RMP-ACL-023).
//
// Limites : un compromis d'hôte n'entraîne pas celui des comptes qui s'y
// connectent (sessions non collectées) ; les administrateurs ajoutés à la main
// sur une machine sont invisibles, et la précédence entre GPO de groupes
// restreints n'est pas évaluée ; Protected Users et
// « compte sensible, ne peut pas être délégué » protègent des comptes que
// ces arêtes supposent usurpables.
package enrich

import (
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Techniques des arêtes hors ACL (ControlEdge.Tech, ControlPath.Techniques).
const (
	TechRBCD          = "rbcd"
	TechConstrained   = "constrained"
	TechUnconstrained = "unconstrained"
	TechADCS          = "adcs"
	TechLocalAdmin    = "localadmin"
)

// HopEdges calcule les arêtes de délégation Kerberos, AD CS et administrateur
// local.
func (d *Directory) HopEdges(snap *model.Snapshot, templates []Template, authorities []Authority, dch []DCHardening, localGroups []GPOLocalGroup) []ControlEdge {
	var out []ControlEdge
	seen := map[string]bool{}
	add := func(e ControlEdge) {
		if e.Trustee == nil || e.Target == nil || e.Trustee.SID == e.Target.SID {
			return
		}
		if e.Trustee.Privileged || forestTier0(e.Trustee.sid) {
			return
		}
		key := e.Trustee.SID + ">" + e.Target.SID + ">" + strings.Join(e.Rights, ",")
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, e)
	}
	d.kerberosEdges(snap, dch, add)
	d.adcsEdges(snap, templates, authorities, dch, add)
	d.localAdminEdges(localGroups, add)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Trustee.SID != b.Trustee.SID {
			return a.Trustee.SID < b.Trustee.SID
		}
		if a.Target.SID != b.Target.SID {
			return a.Target.SID < b.Target.SID
		}
		return strings.Join(a.Rights, ",") < strings.Join(b.Rights, ",")
	})
	return out
}

// hopAccount regroupe, pour un compte, ce que les arêtes de délégation lisent.
type hopAccount struct {
	p       *Principal
	acct    model.Account
	dc      bool
	host    bool // ordinateur : cible possible d'un SPN
	dnsHost string
	sam     string
	rbcd    []byte
	delTo   []string
}

func (d *Directory) hopAccounts(snap *model.Snapshot) (all []hopAccount, byHost map[string]*hopAccount) {
	byHost = map[string]*hopAccount{}
	for _, u := range snap.Users {
		all = append(all, hopAccount{p: d.Lookup(u.SID), acct: u.Account, sam: u.SAMAccountName,
			rbcd: u.AllowedToActOnBehalf, delTo: u.AllowedToDelegateTo})
	}
	for _, c := range snap.Computers {
		all = append(all, hopAccount{p: d.Lookup(c.SID), acct: c.Account, dc: c.IsDomainController(), host: true,
			dnsHost: c.DNSHostName, sam: c.SAMAccountName, rbcd: c.AllowedToActOnBehalf, delTo: c.AllowedToDelegateTo})
	}
	for i := range all {
		a := &all[i]
		if !a.host {
			continue
		}
		if a.dnsHost != "" {
			host := strings.ToLower(a.dnsHost)
			byHost[host] = a
			byHost[strings.SplitN(host, ".", 2)[0]] = a
		}
		if a.sam != "" {
			byHost[strings.ToLower(strings.TrimSuffix(a.sam, "$"))] = a
		}
	}
	return all, byHost
}

// spnHost extrait l'hôte d'un SPN « classe/hôte[:port][/nom] » ; le nom de
// service (classe) est renvoyé à part.
func spnHost(spn string) (class, host string) {
	class, rest, ok := strings.Cut(spn, "/")
	if !ok {
		return "", ""
	}
	host, _, _ = strings.Cut(rest, "/")
	host, _, _ = strings.Cut(host, ":")
	return class, strings.ToLower(host)
}

func (d *Directory) kerberosEdges(snap *model.Snapshot, dch []DCHardening, add func(ControlEdge)) {
	accounts, byHost := d.hopAccounts(snap)

	// Hôtes avec une interface de coercition exposée (sondée et trouvée).
	coercible := map[string]bool{}
	probed := map[string]bool{}
	for _, h := range dch {
		key := strings.ToLower(strings.TrimSuffix(h.Name, "$"))
		probed[key] = h.CoercionProbed
		if h.CoercionProbed && len(h.CoercionExposed) > 0 {
			coercible[key] = true
		}
	}
	var dcs []*hopAccount
	for i := range accounts {
		if accounts[i].dc && accounts[i].acct.Enabled {
			dcs = append(dcs, &accounts[i])
		}
	}
	sort.Slice(dcs, func(i, j int) bool { return dcs[i].p.SID < dcs[j].p.SID })

	for i := range accounts {
		a := &accounts[i]
		if a.p == nil {
			continue
		}
		// RBCD : les principaux listés agissent au nom des utilisateurs auprès de a.
		for _, t := range d.rbcdTrustees(a.rbcd) {
			add(ControlEdge{Trustee: t, Target: a.p, Rights: []string{"RBCD (S4U2Proxy)"}, Tech: TechRBCD})
		}
		if !a.acct.Enabled || a.p.Privileged {
			continue
		}
		// Délégation contrainte.
		for _, spn := range a.delTo {
			_, host := spnHost(spn)
			target := byHost[host]
			if host == "" || target == nil || target.p.SID == a.p.SID {
				continue
			}
			e := ControlEdge{Trustee: a.p, Target: target.p, Rights: []string{"délégation contrainte (" + spn + ")"}, Tech: TechConstrained}
			if !a.acct.HasUAC(model.UACTrustedToAuthForDelegation) {
				e.Conditional = true
				e.Note = "délégation contrainte sans transition de protocole : un ticket de service de l'utilisateur à usurper est nécessaire"
			}
			add(e)
		}
		// Délégation non contrainte (hors DC) : coercition d'un DC.
		if a.acct.HasUAC(model.UACTrustedForDelegation) && !a.dc && len(dcs) > 0 {
			target := dcs[0]
			for _, dc := range dcs {
				if coercible[strings.ToLower(strings.TrimSuffix(dc.sam, "$"))] {
					target = dc
					break
				}
			}
			key := strings.ToLower(strings.TrimSuffix(target.sam, "$"))
			e := ControlEdge{Trustee: a.p, Target: target.p, Rights: []string{"délégation non contrainte + coercition d'un DC"}, Tech: TechUnconstrained}
			if !coercible[key] {
				e.Conditional = true
				if probed[key] {
					e.Note = "délégation non contrainte : aucune interface de coercition RPC exposée sur " + target.p.Name + " (d'autres méthodes de coercition restent possibles)"
				} else {
					e.Note = "délégation non contrainte : coercition d'un DC non testée (--probe rpc)"
				}
			}
			add(e)
		}
	}
}

// rbcdTrustees renvoie les principaux autorisés par un descripteur RBCD.
func (d *Directory) rbcdTrustees(raw []byte) []*Principal {
	if len(raw) == 0 {
		return nil
	}
	sd, err := winsec.ParseSecurityDescriptor(raw)
	if err != nil || sd.DACL == nil {
		return nil
	}
	var out []*Principal
	seen := map[string]bool{}
	for _, ace := range sd.DACL.ACEs {
		if !ace.Type.IsAllow() || ace.Raw != nil || isPlaceholder(ace.SID) {
			continue
		}
		if p := d.Lookup(ace.SID); !seen[p.SID] {
			seen[p.SID] = true
			out = append(out, p)
		}
	}
	return out
}

func (d *Directory) adcsEdges(snap *model.Snapshot, templates []Template, authorities []Authority, dch []DCHardening, addEdge func(ControlEdge)) {
	if len(templates) == 0 && len(authorities) == 0 {
		return
	}
	dom := d.DomainNode(snap.Domain)
	if dom == nil {
		return
	}
	// Les certificats ne servent à s'authentifier que si une autorité est dans
	// NTAuthCertificates ; sans autorité lue, on ne peut pas l'affirmer.
	known, ntauth := len(authorities) > 0, false
	for _, a := range authorities {
		ntauth = ntauth || a.InNTAuth
	}
	strongMapping := false
	for _, h := range dch {
		strongMapping = strongMapping || h.StrongMappingEnforced
	}
	base := func(e ControlEdge) ControlEdge {
		e.Target, e.Tech = dom, TechADCS
		if known && !ntauth {
			e.Conditional = true
			e.Note = "AD CS : aucune autorité d'entreprise n'est dans NTAuthCertificates, les certificats ne permettraient pas l'ouverture de session"
		}
		return e
	}
	enrollers := func(t Template) []*Principal {
		var ps []*Principal
		for _, r := range t.EnrollmentRights {
			if r.Principal != nil && (r.Enroll || r.AutoEnroll || r.FullControl || r.AllExtendedRights) {
				ps = append(ps, r.Principal)
			}
		}
		return ps
	}
	modifiers := func(rs []TrusteeRights) []*Principal {
		var ps []*Principal
		for _, r := range rs {
			if r.Principal != nil && (r.CanModify() || r.IsOwner) {
				ps = append(ps, r.Principal)
			}
		}
		return ps
	}
	byName := d.principalsByName()
	add := func(e ControlEdge) {} // remplacé après la définition de isCAHost
	// Le compte machine d'une autorité contrôle normalement sa propre
	// autorité (c'est un compte Tier 0) : ce n'est pas un chemin d'attaque.
	caHost := map[string]bool{}
	for _, a := range authorities {
		if h, _, _ := strings.Cut(strings.ToLower(a.DNSHostName), "."); h != "" {
			caHost[h] = true
		}
	}
	isCAHost := func(p *Principal) bool {
		return p != nil && caHost[strings.ToLower(strings.TrimSuffix(p.Name, "$"))] && strings.HasSuffix(p.Name, "$")
	}
	add = func(e ControlEdge) {
		if !isCAHost(e.Trustee) {
			addEdge(e)
		}
	}
	userSAN := false
	for _, a := range authorities {
		userSAN = userSAN || a.UserSpecifiedSAN
	}

	for _, t := range templates {
		if !t.Published {
			continue
		}
		clean := !t.ManagerApproval && t.RASignature == 0
		switch {
		case clean && t.EnrolleeSuppliesSubject && t.AllowsAuthentication:
			for _, p := range enrollers(t) {
				add(base(ControlEdge{Trustee: p, Rights: []string{"ESC1 (modèle " + t.Name + ")"}, CutOn: t.DistinguishedName}))
			}
		case clean && userSAN && t.AllowsAuthentication:
			// ESC6 : l'autorité accepte un SAN choisi par le demandeur.
			for _, p := range enrollers(t) {
				e := base(ControlEdge{Trustee: p, Rights: []string{"ESC6 (modèle " + t.Name + ", SAN choisi par le demandeur)"}, CutOn: t.DistinguishedName})
				if strongMapping {
					e.Conditional = true
					e.Note = "ESC6 : le mappage fort des certificats (KB5014754) est appliqué sur un DC au moins"
				}
				add(e)
			}
		}
		if (clean && (t.AnyPurpose || t.EnrollmentAgent)) && !t.AgentRestricted {
			for _, p := range enrollers(t) {
				e := base(ControlEdge{Trustee: p, Rights: []string{"ESC2/ESC3 (agent d'inscription, modèle " + t.Name + ")"}, CutOn: t.DistinguishedName})
				e.Conditional = true
				e.Note = "ESC2/ESC3 : exige un second modèle d'authentification qui accepte l'inscription par un agent"
				add(e)
			}
		}
		for _, p := range modifiers(t.EnrollmentRights) {
			add(base(ControlEdge{Trustee: p, Rights: []string{"ESC4 (écriture sur le modèle " + t.Name + ")"}, CutOn: t.DistinguishedName}))
		}
	}
	for _, a := range authorities {
		for _, p := range modifiers(a.Rights) {
			add(base(ControlEdge{Trustee: p, Rights: []string{"ESC5 (écriture sur l'autorité " + a.Name + ")"}, CutOn: a.DistinguishedName}))
		}
		for _, n := range append(append([]string{}, a.LowPrivManagers...), a.LowPrivOfficers...) {
			if p := byName[n]; p != nil {
				add(base(ControlEdge{Trustee: p, Rights: []string{"ESC7 (gestion de l'autorité " + a.Name + ")"}}))
			}
		}
	}
}

// principalsByName indexe les principaux par nom, dans un ordre stable.
func (d *Directory) principalsByName() map[string]*Principal {
	sids := make([]string, 0, len(d.bySID))
	for s := range d.bySID {
		sids = append(sids, s)
	}
	sort.Strings(sids)
	m := make(map[string]*Principal, len(sids))
	for _, s := range sids {
		p := d.bySID[s]
		if _, dup := m[p.Name]; !dup {
			m[p.Name] = p
		}
	}
	return m
}

// AttackPaths calcule les chemins d'attaque multi-sauts vers le Tier 0 : ceux
// dont le plus court chemin utilise au moins une arête de hops (certaine
// d'abord, conditionnelle sinon).
func (d *Directory) AttackPaths(edges, hops []ControlEdge) []ControlPath {
	if len(hops) == 0 {
		return []ControlPath{}
	}
	all := append(append([]ControlEdge(nil), edges...), hops...)
	var certain []ControlEdge
	for _, e := range all {
		if !e.Conditional {
			certain = append(certain, e)
		}
	}
	bySource := func(ps []ControlPath) map[string]ControlPath {
		m := make(map[string]ControlPath, len(ps))
		for _, p := range ps {
			m[p.SourceSID] = p
		}
		return m
	}
	cert := bySource(d.pathsOver(certain))
	full := d.pathsOver(all)
	out := []ControlPath{}
	for _, p := range full {
		if c, ok := cert[p.SourceSID]; ok && len(c.Techniques) > 0 {
			p = c
		} else if len(p.Techniques) == 0 {
			continue
		}
		out = append(out, p)
	}
	sortPaths(out)
	return out
}

func (d *Directory) pathsOver(edges []ControlEdge) []ControlPath {
	g := d.newPathGraph(edges)
	dist, next := g.search(g.tier0Seeds(), nil)
	var paths []ControlPath
	for sid := range g.sources {
		if dist[sid] == 0 {
			continue
		}
		src := d.bySID[sid]
		if src == nil || src.Privileged {
			continue
		}
		cp := g.path(src, dist, next)
		cp.Privileged = true
		paths = append(paths, cp)
	}
	return paths
}

// localAdminEdges relie chaque membre ajouté par GPO aux Administrateurs
// locaux aux ordinateurs atteints. Les DC sont exclus : leurs groupes BUILTIN
// sont ceux du domaine. Un ordinateur Tier 0 dont le compte n'est pas
// privilégié est représenté par un nœud cible propre : en prendre le contrôle
// suffit, sans que les autres droits sur son compte deviennent des chemins.
func (d *Directory) localAdminEdges(groups []GPOLocalGroup, add func(ControlEdge)) {
	hostNodes := map[string]*Principal{}
	for _, g := range groups {
		for _, admin := range g.admins {
			sid, err := winsec.ParseSIDString(admin)
			if err != nil {
				continue
			}
			trustee := d.Lookup(sid)
			for _, c := range g.hosts {
				if c.DomainController || !c.Enabled {
					continue
				}
				hsid, err := winsec.ParseSIDString(c.SID)
				if err != nil {
					continue
				}
				target := d.Lookup(hsid)
				if c.Tier == Tier0 && !target.Privileged {
					if hostNodes[c.SID] == nil {
						node := *target
						node.SID, node.Privileged = "host:"+target.SID, true
						hostNodes[c.SID] = &node
					}
					target = hostNodes[c.SID]
				}
				e := ControlEdge{Trustee: trustee, Target: target, Tech: TechLocalAdmin,
					Rights: []string{"administrateur local (GPO " + g.GPO + ")"}}
				if g.Filtered {
					e.Conditional = true
					e.Note = "administrateur local : la préférence de la GPO « " + g.GPO + " » est ciblée au niveau de l'élément"
				}
				add(e)
			}
		}
	}
}
