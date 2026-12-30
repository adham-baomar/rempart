// internal/enrich/tier1.go
//
// Modèle de tiering étendu au Tier 1, déduit de l'arborescence des UO.
//
// Dans le modèle d'administration en tiers (ANSSI, Microsoft), les comptes,
// groupes et serveurs de chaque tier sont rangés sous une UO dédiée, par
// exemple OU=T1,OU=ADMIN,… L'annuaire ne dit nulle part ailleurs qui
// administre les serveurs : cette UO est donc la source de vérité.
//
// Détection : une UO dont le nom (premier RDN) est T1, Tier 1, Tier1, Tier-1
// ou Tier_1 (casse ignorée) est une UO Tier 1 ; même chose avec 0 pour le
// Tier 0 et 2 pour le Tier 2 (postes de travail). Les options --tier0-ou,
// --tier1-ou et --tier2-ou remplacent la détection automatique du tier
// concerné. Une UO imbriquée dans une UO du même tier
// n'est pas répétée ; un objet sous deux UO de tiers différents relève de la
// plus proche.
//
// Classement d'un objet :
//   - Tier 0 : privilégié (groupes Tier 0, voir directory.go), contrôleur de
//     domaine, serveur d'une autorité de certification d'entreprise, ou rangé
//     sous une UO Tier 0 ;
//   - Tier 1 : rangé sous une UO Tier 1 (comptes, groupes, ordinateurs,
//     sous-UO), plus les GPO liées à ces UO ;
//   - Tier 2 : rangé sous une UO Tier 2 (postes de travail) ; pour l'analyse
//     du Tier 1, un objet Tier 2 est traité comme un objet sans tier ;
//   - sinon, aucun tier (non classé).
//
// Chemins vers le Tier 1 (collection tier1_paths) : même calcul que vers le
// Tier 0 (paths.go), avec pour cibles les objets Tier 1. Pour ne pas rapporter
// deux fois la même faiblesse, tout ce qui atteint déjà le Tier 0 (et tout
// objet Tier 0) est exclu : ni source, ni étape. Sont rapportés les principaux
// sans tier qui contrôlent un objet Tier 1, et les membres sans tier d'un
// groupe Tier 1.
//
// Serveurs membres (collection member_servers) : ordinateurs Windows Server
// qui ne sont pas contrôleurs de domaine, avec leur tier, pour repérer ceux
// qui sont rangés hors des UO de tiering.
//
// Sans UO Tier 1 (ou sans collecte des UO), les deux collections sont
// déclarées indisponibles : les règles correspondantes sont « non évaluées »
// avec la raison, plutôt que conformes à tort.
package enrich

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// Valeurs du champ tier des comptes, groupes et serveurs.
const (
	TierNone = ""
	Tier0    = "tier0"
	Tier1    = "tier1"
	Tier2    = "tier2"
)

// Options règle l'enrichissement.
type Options struct {
	// Tier0OUs et Tier1OUs (DN) remplacent la détection automatique des UO
	// du tier concerné.
	Tier0OUs []string
	Tier1OUs []string
	Tier2OUs []string
	// EmergencyAccounts : comptes de secours déclarés (« compte » ou
	// « DOMAINE\compte ») ; le RID 500 l'est toujours.
	EmergencyAccounts []string
	// Forest : collecte de forêt dont fait partie le snapshot (nil : snapshot
	// seul ; les autres domaines ne sont alors connus que par les approbations).
	Forest *ForestContext
	// PatchTable : table des correctifs des DC (nil : table intégrée).
	PatchTable *PatchTable
}

// TierOU décrit une UO de tiering retenue et son contenu.
type TierOU struct {
	DN        string   `json:"dn"`
	Tier      int      `json:"tier"`
	Source    string   `json:"source"` // "auto" ou "option"
	OUs       int      `json:"ous"`    // UO du sous-arbre, elle comprise
	Computers int      `json:"computers"`
	Users     int      `json:"users"`
	Groups    int      `json:"groups"`
	GPOs      []string `json:"gpos"` // GPO liées à l'UO ou à ses sous-UO
}

// Tiering résume l'arborescence de tiering retenue.
type Tiering struct {
	Tier0OUs []TierOU `json:"tier0Ous"`
	Tier1OUs []TierOU `json:"tier1Ous"`
	// Tier2OUs : UO des postes de travail et de leurs administrateurs. Leurs
	// objets ne sont ni des cibles ni des principaux de confiance pour le
	// Tier 1 ; l'UO sert à expliquer où est rangé un serveur.
	Tier2OUs []TierOU `json:"tier2Ous"`
	// Tier1Reason : vide si le Tier 1 est analysé, sinon la raison.
	Tier1Reason string `json:"tier1Reason,omitempty"`
	// Tier0Hosts : serveurs d'autorités de certification d'entreprise classés
	// Tier 0 hors UO Tier 0 (les DC le sont toujours).
	Tier0Hosts []string `json:"tier0Hosts"`
	Warnings   []string `json:"warnings,omitempty"`

	ous []tierScope // UO retenues, triées de la plus profonde à la plus haute
}

// Tier1Available indique si le Tier 1 peut être analysé.
func (t *Tiering) Tier1Available() bool { return t != nil && t.Tier1Reason == "" }

type tierScope struct {
	dn   string // minuscules
	tier int
}

// tierOUName reconnaît « T1 », « Tier 1 », « Tier-1 », « Tier_1 », « Tier1 ».
var tierOUName = regexp.MustCompile(`(?i)^(?:t|tier)[ _-]?([012])$`)

// tierOfDN renvoie le tier de l'UO la plus proche qui contient dn, ou -1.
func (t *Tiering) tierOfDN(dn string) int {
	if t == nil || dn == "" {
		return -1
	}
	l := strings.ToLower(dn)
	for _, s := range t.ous {
		if l == s.dn || strings.HasSuffix(l, ","+s.dn) {
			return s.tier
		}
	}
	return -1
}

// TierOf renvoie le tier (0 ou 1) de l'UO de tiering qui contient dn, ou -1.
func (t *Tiering) TierOf(dn string) int { return t.tierOfDN(dn) }

// MemberServer est un serveur membre (Windows Server, hors DC).
type MemberServer struct {
	Computer
	// TierReason explique le classement (UO, autorité de certification…).
	TierReason string `json:"tierReason" expr:"tierReason"`
	// ParentDN : UO ou conteneur où se trouve le serveur.
	ParentDN string `json:"parentDn" expr:"parentDn"`
}

// detectTiering retient les UO de tiering.
func detectTiering(snap *model.Snapshot, opt Options) *Tiering {
	t := &Tiering{Tier0OUs: []TierOU{}, Tier1OUs: []TierOU{}, Tier2OUs: []TierOU{}, Tier0Hosts: []string{}}
	cs := snap.Containers
	if cs == nil {
		t.Tier1Reason = "UO non collectées (snapshot sans la source ldap_containers) : relancer la collecte"
		return t
	}
	ous := map[string]string{} // DN minuscule -> DN
	for _, c := range cs.Items {
		if c.HasClass("organizationalUnit") {
			ous[strings.ToLower(c.DN)] = c.DN
		}
	}
	pick := func(tier int, given []string) []TierOU {
		var out []TierOU
		if len(given) > 0 {
			for _, dn := range given {
				real, ok := ous[strings.ToLower(strings.TrimSpace(dn))]
				if !ok {
					t.Warnings = append(t.Warnings, fmt.Sprintf("--tier%d-ou %q : UO introuvable dans le snapshot, ignorée", tier, dn))
					continue
				}
				out = append(out, TierOU{DN: real, Tier: tier, Source: "option"})
			}
		} else {
			for _, dn := range ous {
				m := tierOUName.FindStringSubmatch(rdnValue(dn))
				if m != nil && m[1] == fmt.Sprint(tier) {
					out = append(out, TierOU{DN: dn, Tier: tier, Source: "auto"})
				}
			}
		}
		// Une UO contenue dans une autre UO du même tier n'est pas répétée.
		var kept []TierOU
		for _, a := range out {
			nested := false
			for _, b := range out {
				la, lb := strings.ToLower(a.DN), strings.ToLower(b.DN)
				if la != lb && strings.HasSuffix(la, ","+lb) {
					nested = true
					break
				}
			}
			if !nested && !containsOU(kept, a.DN) {
				kept = append(kept, a)
			}
		}
		sort.Slice(kept, func(i, j int) bool { return strings.ToLower(kept[i].DN) < strings.ToLower(kept[j].DN) })
		return kept
	}
	t.Tier0OUs = nonNilOUs(pick(0, opt.Tier0OUs))
	t.Tier1OUs = nonNilOUs(pick(1, opt.Tier1OUs))
	t.Tier2OUs = nonNilOUs(pick(2, opt.Tier2OUs))
	for _, o := range t.all() {
		t.ous = append(t.ous, tierScope{dn: strings.ToLower(o.DN), tier: o.Tier})
	}
	// La plus profonde d'abord : un objet relève de l'UO de tiering la plus proche.
	sort.SliceStable(t.ous, func(i, j int) bool { return len(t.ous[i].dn) > len(t.ous[j].dn) })
	if len(t.Tier1OUs) == 0 {
		if len(opt.Tier1OUs) > 0 {
			t.Tier1Reason = "aucune des UO données par --tier1-ou n'existe dans le snapshot"
		} else {
			t.Tier1Reason = "aucune UO Tier 1 trouvée (nom attendu : T1, Tier 1, Tier1 ou Tier-1) ; préciser --tier1-ou \"<DN>\""
		}
	}

	// Contenu de chaque UO retenue.
	count := func(list []TierOU) {
		for i := range list {
			o := &list[i]
			o.GPOs = []string{}
			in := func(dn string) bool {
				// Objet qui relève de cette UO (et pas d'une UO de tiering plus proche).
				l, root := strings.ToLower(dn), strings.ToLower(o.DN)
				if l != root && !strings.HasSuffix(l, ","+root) {
					return false
				}
				return t.closestOU(dn) == root
			}
			for _, u := range snap.Users {
				if in(u.DN) {
					o.Users++
				}
			}
			for _, c := range snap.Computers {
				if in(c.DN) {
					o.Computers++
				}
			}
			for _, g := range snap.Groups {
				if in(g.DN) {
					o.Groups++
				}
			}
			for _, c := range cs.Items {
				if !c.HasClass("organizationalUnit") || !in(c.DN) {
					continue
				}
				o.OUs++
				for _, l := range model.ParseGPLink(c.GPLink) {
					if l.Disabled {
						continue
					}
					name := gpoName(cs, l.DN)
					if !contains(o.GPOs, name) {
						o.GPOs = append(o.GPOs, name)
					}
				}
			}
			sort.Strings(o.GPOs)
		}
	}
	count(t.Tier0OUs)
	count(t.Tier1OUs)
	count(t.Tier2OUs)
	return t
}

// closestOU renvoie l'UO de tiering (minuscules) la plus proche de dn.
func (t *Tiering) closestOU(dn string) string {
	l := strings.ToLower(dn)
	for _, s := range t.ous {
		if l == s.dn || strings.HasSuffix(l, ","+s.dn) {
			return s.dn
		}
	}
	return ""
}

func containsOU(list []TierOU, dn string) bool {
	for _, o := range list {
		if strings.EqualFold(o.DN, dn) {
			return true
		}
	}
	return false
}

func nonNilOUs(l []TierOU) []TierOU {
	if l == nil {
		return []TierOU{}
	}
	return l
}

// rdnValue renvoie la valeur du premier RDN (« T1 » pour « OU=T1,OU=ADMIN,… »).
func rdnValue(dn string) string {
	first := firstRDN(dn)
	if i := strings.IndexByte(first, '='); i >= 0 {
		return strings.TrimSpace(first[i+1:])
	}
	return first
}

func gpoName(cs *model.Containers, dn string) string {
	for _, g := range cs.GPOs {
		if strings.EqualFold(g.DN, dn) {
			if g.DisplayName != "" {
				return g.DisplayName
			}
			return g.Name
		}
	}
	return firstRDN(dn)
}

// caHosts renvoie les noms DNS (minuscules) des serveurs d'autorités de
// certification d'entreprise : ils relèvent du Tier 0 (ESC7, Golden Certificate).
func caHosts(snap *model.Snapshot) map[string]bool {
	out := map[string]bool{}
	if snap.ADCS == nil {
		return out
	}
	for _, es := range snap.ADCS.EnrollmentServices {
		if h := strings.ToLower(strings.TrimSpace(es.DNSHostName)); h != "" {
			out[h] = true
		}
	}
	return out
}

// applyTiers renseigne le champ tier des comptes et groupes enrichis, et
// renvoie les serveurs membres.
func (t *Tiering) applyTiers(snap *model.Snapshot, users []User, computers []Computer, groups []Group) []MemberServer {
	cas := caHosts(snap)
	var hosts []string
	for i := range users {
		users[i].Tier = t.accountTier(&users[i].Account, false)
	}
	servers := []MemberServer{}
	for i := range computers {
		c := &computers[i]
		isCA := cas[strings.ToLower(c.DNSHostName)]
		c.Tier = t.accountTier(&c.Account, isCA)
		if isCA && t.tierOfDN(c.DistinguishedName) != 0 {
			hosts = append(hosts, c.SAMAccountName)
		}
		if c.DomainController || !strings.Contains(strings.ToLower(c.OperatingSystem), "server") {
			continue
		}
		ms := MemberServer{Computer: *c, ParentDN: parentDN(c.DistinguishedName)}
		switch {
		case c.Privileged:
			ms.TierReason = "membre d'un groupe Tier 0"
		case isCA:
			ms.TierReason = "serveur d'autorité de certification"
		case c.Tier == Tier2:
			ms.TierReason = "rangé dans le Tier 2 (postes de travail) sous " + t.closestOUDN(c.DistinguishedName)
		case c.Tier != TierNone:
			ms.TierReason = "rangé sous " + t.closestOUDN(c.DistinguishedName)
		default:
			ms.TierReason = "hors des UO de tiering"
		}
		servers = append(servers, ms)
	}
	for i := range groups {
		g := &groups[i]
		switch {
		case g.Privileged || t.tierOfDN(g.DistinguishedName) == 0:
			g.Tier = Tier0
		case t.tierOfDN(g.DistinguishedName) == 1:
			g.Tier = Tier1
		case t.tierOfDN(g.DistinguishedName) == 2:
			g.Tier = Tier2
		}
	}
	sort.Strings(hosts)
	t.Tier0Hosts = append(t.Tier0Hosts, hosts...)
	sort.Slice(servers, func(i, j int) bool { return servers[i].SAMAccountName < servers[j].SAMAccountName })
	return servers
}

func (t *Tiering) accountTier(a *Account, caHost bool) string {
	switch {
	case a.Privileged || a.DomainController || caHost || t.tierOfDN(a.DistinguishedName) == 0:
		return Tier0
	case t.tierOfDN(a.DistinguishedName) == 1:
		return Tier1
	case t.tierOfDN(a.DistinguishedName) == 2:
		return Tier2
	}
	return TierNone
}

// all renvoie les UO de tiering de tous les tiers.
func (t *Tiering) all() []TierOU {
	out := append([]TierOU{}, t.Tier0OUs...)
	out = append(out, t.Tier1OUs...)
	return append(out, t.Tier2OUs...)
}

// closestOUDN renvoie le DN (casse d'origine) de l'UO de tiering la plus proche.
func (t *Tiering) closestOUDN(dn string) string {
	c := t.closestOU(dn)
	for _, o := range t.all() {
		if strings.ToLower(o.DN) == c {
			return o.DN
		}
	}
	return c
}

// Tier1Paths calcule les chemins des principaux sans tier vers les objets
// Tier 1. tier0Hosts : SID des ordinateurs classés Tier 0 hors UO (DC,
// autorités de certification).
func (d *Directory) Tier1Paths(edges []ControlEdge, t *Tiering, snap *model.Snapshot, tier0Hosts map[string]bool) []ControlPath {
	paths := []ControlPath{}
	if !t.Tier1Available() {
		return paths
	}
	g := d.newPathGraph(edges)
	t0dist, _ := g.search(g.tier0Seeds(), nil)

	// Objets Tier 0 par classement (UO Tier 0, DC, autorités) : exclus comme
	// les objets qui atteignent déjà le Tier 0.
	isTier0 := func(sid string) bool {
		if _, ok := t0dist[sid]; ok {
			return true
		}
		if tier0Hosts[sid] {
			return true
		}
		p := g.node(sid)
		return p != nil && t.tierOfDN(p.DN) == 0
	}

	// Cibles : objets de l'annuaire et nœuds structurels sous une UO Tier 1,
	// et GPO liées à ces UO.
	tier1GPO := map[string]bool{}
	if cs := snap.Containers; cs != nil {
		for _, c := range cs.Items {
			if c.HasClass("organizationalUnit") && t.tierOfDN(c.DN) == 1 {
				for _, l := range model.ParseGPLink(c.GPLink) {
					if !l.Disabled {
						tier1GPO["gpo:"+strings.ToLower(l.DN)] = true
					}
				}
			}
		}
	}
	isTarget := func(sid string, p *Principal) bool {
		if isTier0(sid) {
			return false
		}
		return t.tierOfDN(p.DN) == 1 || tier1GPO[sid]
	}
	var seeds []string
	seedSet := map[string]bool{}
	for sid, p := range d.bySID {
		if isTarget(sid, p) {
			seeds = append(seeds, sid)
			seedSet[sid] = true
		}
	}
	for sid, p := range g.nodes {
		if isTarget(sid, p) {
			seeds = append(seeds, sid)
			seedSet[sid] = true
		}
	}
	dist, next := g.search(seeds, isTier0)

	// Sources : trustees d'un droit, et membres directs d'un groupe Tier 1.
	sources := map[string]bool{}
	for sid := range g.sources {
		sources[sid] = true
	}
	for member, groups := range d.memberOf {
		for _, grp := range groups {
			if seedSet[grp] {
				sources[member] = true
			}
		}
	}
	for sid := range sources {
		if dist[sid] == 0 || isTier0(sid) { // non atteint, cible, ou Tier 0
			continue
		}
		src := d.bySID[sid]
		if src == nil {
			continue
		}
		if tier := t.tierOfDN(src.DN); src.Privileged || tier == 0 || tier == 1 {
			continue
		}
		cp := g.path(src, dist, next)
		cp.TargetTier = 1
		paths = append(paths, cp)
	}
	sortPaths(paths)
	return paths
}
