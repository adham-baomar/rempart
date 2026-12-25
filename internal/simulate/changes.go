// internal/simulate/changes.go
//
// Simulateur « what-if » : retraits virtuels appliqués à un snapshot en
// mémoire (rien n'est écrit dans l'annuaire ni sur le disque). Le snapshot
// modifié repasse ensuite par la même analyse que « rempart analyze » : toutes
// les règles, pas seulement le graphe, voient le changement.
//
//	membre>groupe      retire un membre direct d'un groupe
//	qui>objet          retire les droits (ACE d'autorisation) d'un principal sur
//	                   un objet, et la propriété s'il est propriétaire
//	gpo>conteneur      supprime le lien d'une GPO sur un domaine ou une UO
package simulate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Natures de changement.
const (
	KindRemoveMember = "remove_member"
	KindRemoveACE    = "remove_ace"
	KindUnlinkGPO    = "unlink_gpo"
)

// Change est un retrait demandé : Source>Target (voir l'en-tête du fichier).
type Change struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Target string `json:"target"`
}

// Applied décrit un retrait effectué sur le snapshot.
type Applied struct {
	Change
	Description string   `json:"description"`
	Warnings    []string `json:"warnings,omitempty"`
}

// Parse lit « source>cible ».
func Parse(kind, arg string) (Change, error) {
	src, dst, ok := strings.Cut(arg, ">")
	src, dst = strings.TrimSpace(src), strings.TrimSpace(dst)
	if !ok || src == "" || dst == "" {
		return Change{}, fmt.Errorf("%q : forme « source>cible » attendue", arg)
	}
	return Change{Kind: kind, Source: src, Target: dst}, nil
}

// Apply modifie snap. Un changement sans effet est une erreur : une simulation
// qui n'a rien retiré ne doit pas passer pour « aucun gain ».
func Apply(snap *model.Snapshot, changes []Change) ([]Applied, error) {
	var out []Applied
	for _, c := range changes {
		dir := enrich.NewDirectory(snap)
		var a Applied
		var err error
		switch c.Kind {
		case KindRemoveMember:
			a, err = removeMember(snap, dir, c)
		case KindRemoveACE:
			a, err = removeACE(snap, dir, c)
		case KindUnlinkGPO:
			a, err = unlinkGPO(snap, c)
		default:
			err = fmt.Errorf("changement inconnu %q", c.Kind)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// cn renvoie la valeur du premier composant d'un DN.
func cn(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			dn = dn[:i]
		}
	}
	_, v, _ := strings.Cut(dn, "=")
	return v
}

// principal résout un nom : SID, DN, nom de connexion (« DOMAINE\nom » admis,
// « $ » facultatif pour un ordinateur), à défaut le CN.
func principal(snap *model.Snapshot, dir *enrich.Directory, name string) (*enrich.Principal, error) {
	short := name
	if dom, rest, ok := strings.Cut(name, `\`); ok &&
		(strings.EqualFold(dom, snap.Domain.NetBIOSName) || strings.EqualFold(dom, snap.Domain.DNSName)) {
		short = rest
	}
	all := dir.Principals()
	for _, match := range []func(*enrich.Principal) bool{
		func(p *enrich.Principal) bool { return strings.EqualFold(p.SID, name) || strings.EqualFold(p.DN, name) },
		func(p *enrich.Principal) bool {
			return strings.EqualFold(p.Name, short) || (p.Kind == enrich.KindComputer && strings.EqualFold(p.Name, short+"$"))
		},
		func(p *enrich.Principal) bool { return p.DN != "" && strings.EqualFold(cn(p.DN), short) },
	} {
		var found []*enrich.Principal
		for _, p := range all {
			if match(p) {
				found = append(found, p)
			}
		}
		if len(found) == 1 {
			return found[0], nil
		}
		if len(found) > 1 {
			var ids []string
			for _, p := range found {
				ids = append(ids, p.SID)
			}
			return nil, fmt.Errorf("%q désigne plusieurs principaux : préciser le SID (%s)", name, strings.Join(ids, ", "))
		}
	}
	return nil, fmt.Errorf("principal %q introuvable dans le snapshot", name)
}

// memberSID identifie le membre désigné par un DN de l'attribut member.
func memberSID(dir *enrich.Directory, byDN map[string]string, dn string) string {
	if s := byDN[strings.ToLower(dn)]; s != "" {
		return s
	}
	// Principal de sécurité étranger : son CN est le SID.
	if sid, err := winsec.ParseSIDString(cn(dn)); err == nil {
		return dir.Lookup(sid).SID
	}
	return ""
}

func removeMember(snap *model.Snapshot, dir *enrich.Directory, c Change) (Applied, error) {
	m, err := principal(snap, dir, c.Source)
	if err != nil {
		return Applied{}, err
	}
	g, err := principal(snap, dir, c.Target)
	if err != nil {
		return Applied{}, err
	}
	byDN := map[string]string{}
	for _, p := range dir.Principals() {
		if p.DN != "" {
			byDN[strings.ToLower(p.DN)] = p.SID
		}
	}
	var group *model.Group
	for i := range snap.Groups {
		if snap.Groups[i].SID.String() == g.SID {
			group = &snap.Groups[i]
		}
	}
	if group == nil {
		return Applied{}, fmt.Errorf("%q n'est pas un groupe collecté", c.Target)
	}
	before := len(group.Members)
	group.Members = slices.DeleteFunc(group.Members, func(dn string) bool { return memberSID(dir, byDN, dn) == m.SID })
	if len(group.Members) == before {
		if primaryGroup(snap, m.SID) == g.SID {
			return Applied{}, fmt.Errorf("%s est le groupe principal de %s : il se change par primaryGroupID, ce retrait n'est pas simulé", g.Name, m.Name)
		}
		var direct []string
		for i := range snap.Groups {
			for _, dn := range snap.Groups[i].Members {
				if memberSID(dir, byDN, dn) == m.SID {
					direct = append(direct, snap.Groups[i].SAMAccountName)
				}
			}
		}
		slices.Sort(direct)
		return Applied{}, fmt.Errorf("%s n'est pas membre direct de %s (groupes directs : %s)", m.Name, g.Name, orNone(direct))
	}
	return Applied{Change: c, Description: fmt.Sprintf("%s retiré du groupe %s", m.Name, g.Name)}, nil
}

func primaryGroup(snap *model.Snapshot, sid string) string {
	rid := uint32(0)
	for _, u := range snap.Users {
		if u.SID.String() == sid {
			rid = u.PrimaryGroupID
		}
	}
	for _, c := range snap.Computers {
		if c.SID.String() == sid {
			rid = c.PrimaryGroupID
		}
	}
	if rid == 0 || snap.Domain.SID.IsZero() {
		return ""
	}
	return snap.Domain.SID.WithRID(rid).String()
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "aucun"
	}
	return strings.Join(s, ", ")
}

// unlinkGPO supprime les liens d'une GPO sur un domaine ou une UO.
func unlinkGPO(snap *model.Snapshot, c Change) (Applied, error) {
	cs := snap.Containers
	if cs == nil {
		return Applied{}, fmt.Errorf("UO et GPO non collectées (snapshot sans la source ldap_containers)")
	}
	var gpos []model.GPO
	for _, g := range cs.GPOs {
		if strings.EqualFold(g.DN, c.Source) || strings.EqualFold(g.DisplayName, c.Source) || strings.EqualFold(g.Name, c.Source) {
			gpos = append(gpos, g)
		}
	}
	if len(gpos) != 1 {
		return Applied{}, fmt.Errorf("GPO %q : %d correspondance(s) ; donner son nom, son GUID ou son DN", c.Source, len(gpos))
	}
	var targets []int
	for i, ct := range cs.Items {
		isDomain := strings.EqualFold(ct.DN, snap.Domain.DN) && strings.EqualFold(c.Target, snap.Domain.DNSName)
		if isDomain || strings.EqualFold(ct.DN, c.Target) || strings.EqualFold(cn(ct.DN), c.Target) ||
			strings.HasPrefix(strings.ToLower(ct.DN), strings.ToLower(c.Target)+",") {
			targets = append(targets, i)
		}
	}
	if len(targets) != 1 {
		return Applied{}, fmt.Errorf("conteneur %q : %d correspondance(s) ; donner son DN", c.Target, len(targets))
	}
	ct := &cs.Items[targets[0]]
	var kept strings.Builder
	removed := false
	for rest := ct.GPLink; ; {
		start := strings.IndexByte(rest, '[')
		if start < 0 {
			break
		}
		end := strings.IndexByte(rest[start:], ']')
		if end < 0 {
			break
		}
		entry := rest[start : start+end+1]
		rest = rest[start+end+1:]
		if l := model.ParseGPLink(entry); len(l) == 1 && strings.EqualFold(l[0].DN, gpos[0].DN) {
			removed = true
			continue
		}
		kept.WriteString(entry)
	}
	name := gpos[0].DisplayName
	if name == "" {
		name = gpos[0].Name
	}
	if !removed {
		var where []string
		for _, it := range cs.Items {
			for _, l := range model.ParseGPLink(it.GPLink) {
				if strings.EqualFold(l.DN, gpos[0].DN) {
					where = append(where, it.DN)
				}
			}
		}
		return Applied{}, fmt.Errorf("la GPO « %s » n'est pas liée à %s (liens : %s)", name, ct.DN, orNone(where))
	}
	ct.GPLink = kept.String()
	return Applied{Change: c, Description: fmt.Sprintf("GPO « %s » déliée de %s", name, ct.DN)}, nil
}
