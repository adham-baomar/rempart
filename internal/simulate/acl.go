// internal/simulate/acl.go
//
// Retrait virtuel des droits d'un principal sur un objet : les ACE
// d'autorisation à son SID sont ôtées du descripteur, et la propriété passe à
// Domain Admins s'il était propriétaire. Depuis un conteneur, les copies
// héritées sur les objets du sous-arbre sont ôtées aussi ; depuis
// AdminSDHolder, les copies sur les objets protégés (SDProp).
package simulate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// securable est un objet de l'annuaire et ses descripteurs modifiables.
type securable struct {
	dn         string
	names      []string
	sds        []*[]byte
	adminCount bool
}

// securables indexe les objets par DN (minuscules).
func securables(snap *model.Snapshot) map[string]*securable {
	out := map[string]*securable{}
	add := func(o *model.Object, adminCount bool, names ...string) *securable {
		key := strings.ToLower(o.DN)
		s := out[key]
		if s == nil {
			s = &securable{dn: o.DN}
			out[key] = s
		}
		// « OU=Serveurs » est le nom que les chemins donnent à un conteneur.
		rdn, _, _ := strings.Cut(o.DN, ",")
		s.names = append(s.names, append(names, o.DN, o.Name, cn(o.DN), rdn)...)
		s.sds = append(s.sds, &o.SecurityDescriptor)
		s.adminCount = s.adminCount || adminCount
		return s
	}
	for i := range snap.Users {
		u := &snap.Users[i]
		s := add(&u.Object, u.AdminCount, u.SAMAccountName, u.SID.String())
		s.sds = append(s.sds, &u.GroupMSAMembership)
	}
	for i := range snap.Computers {
		c := &snap.Computers[i]
		s := add(&c.Object, c.AdminCount, c.SAMAccountName, strings.TrimSuffix(c.SAMAccountName, "$"), c.SID.String())
		s.sds = append(s.sds, &c.AllowedToActOnBehalf)
	}
	for i := range snap.Groups {
		g := &snap.Groups[i]
		add(&g.Object, g.AdminCount, g.SAMAccountName, g.SID.String())
	}
	add(&snap.Domain.Object, false, snap.Domain.DNSName, snap.Domain.NetBIOSName)
	if cs := snap.Containers; cs != nil {
		for i := range cs.Items {
			add(&cs.Items[i].Object, false)
		}
		for i := range cs.GPOs {
			g := &cs.GPOs[i]
			s := add(&g.Object, false, g.DisplayName)
			if v := g.Sysvol; v != nil {
				s.sds = append(s.sds, &v.SecurityDescriptor)
				for j := range v.Entries {
					s.sds = append(s.sds, &v.Entries[j].SecurityDescriptor)
				}
			}
		}
		if cs.AdminSDHolder != nil {
			add(cs.AdminSDHolder, false, "AdminSDHolder")
		}
	}
	if a := snap.ADCS; a != nil {
		for i := range a.Templates {
			add(&a.Templates[i].Object, false)
		}
		for i := range a.EnrollmentServices {
			add(&a.EnrollmentServices[i].Object, false, a.EnrollmentServices[i].CAName)
		}
		for i := range a.RootCAs {
			add(&a.RootCAs[i].Object, false)
		}
		for i := range a.AIACAs {
			add(&a.AIACAs[i].Object, false)
		}
		if a.NTAuth != nil {
			add(&a.NTAuth.Object, false)
		}
		for i := range a.IssuancePolicies {
			add(&a.IssuancePolicies[i].Object, false)
		}
		for i := range a.Containers {
			add(&a.Containers[i], false)
		}
	}
	return out
}

func findSecurable(all map[string]*securable, name string) (*securable, error) {
	if s := all[strings.ToLower(name)]; s != nil {
		return s, nil
	}
	var found []string
	for key, s := range all {
		if slices.ContainsFunc(s.names, func(n string) bool { return n != "" && strings.EqualFold(n, name) }) {
			found = append(found, key)
		}
	}
	slices.Sort(found)
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("objet %q introuvable dans le snapshot", name)
	case 1:
		return all[found[0]], nil
	}
	return nil, fmt.Errorf("%q désigne plusieurs objets : préciser le DN (%s)", name, strings.Join(found, " | "))
}

// strip ôte les ACE désignées par drop et, si owner est fourni, remplace par
// lui le propriétaire sid. Un descripteur inchangé n'est pas réécrit.
func strip(raw *[]byte, sid winsec.SID, owner *winsec.SID, drop func(winsec.ACE) bool) (removed []winsec.ACE, ownerChanged bool, err error) {
	if len(*raw) == 0 {
		return nil, false, nil
	}
	desc, err := winsec.ParseSecurityDescriptor(*raw)
	if err != nil {
		return nil, false, nil // illisible : l'analyse le signale déjà
	}
	if desc.DACL != nil {
		desc.DACL.ACEs = slices.DeleteFunc(desc.DACL.ACEs, func(a winsec.ACE) bool {
			if a.Type.IsAllow() && a.SID.Equal(sid) && drop(a) {
				removed = append(removed, a)
				return true
			}
			return false
		})
	}
	if owner != nil && desc.Owner != nil && desc.Owner.Equal(sid) {
		desc.Owner, ownerChanged = owner, true
	}
	if len(removed) == 0 && !ownerChanged {
		return nil, false, nil
	}
	b, err := desc.Marshal()
	if err != nil {
		return nil, false, fmt.Errorf("réécriture du descripteur : %w", err)
	}
	*raw = b
	return removed, ownerChanged, nil
}

// sameGrant : même autorisation, aux drapeaux d'héritage près.
func sameGrant(a, b winsec.ACE) bool {
	return a.Type == b.Type && a.Mask == b.Mask && a.ObjectFlags == b.ObjectFlags && a.ObjectType == b.ObjectType &&
		a.InheritedObjectType == b.InheritedObjectType
}

// origin remonte d'un objet dont les droits de sid sont tous hérités jusqu'au
// conteneur qui les pose : c'est là qu'ils se retirent. Sans conteneur
// identifié, l'objet lui-même.
func origin(all map[string]*securable, sid winsec.SID, dn string) string {
	grants := func(s *securable) (explicit, inherited bool) {
		for _, raw := range s.sds {
			if len(*raw) == 0 {
				continue
			}
			desc, err := winsec.ParseSecurityDescriptor(*raw)
			if err != nil || desc.DACL == nil {
				continue
			}
			explicit = explicit || (desc.Owner != nil && desc.Owner.Equal(sid))
			for _, a := range desc.DACL.ACEs {
				if a.Type.IsAllow() && a.SID.Equal(sid) {
					explicit, inherited = explicit || !a.IsInherited(), inherited || a.IsInherited()
				}
			}
		}
		return explicit, inherited
	}
	obj := all[strings.ToLower(dn)]
	if obj == nil {
		return dn
	}
	if explicit, inherited := grants(obj); explicit || !inherited {
		return dn
	}
	for rest := obj.dn; ; {
		_, parent, ok := strings.Cut(rest, ",")
		for ok && strings.HasSuffix(rest[:len(rest)-len(parent)-1], `\`) {
			var more string
			_, more, ok = strings.Cut(parent, ",")
			parent = more
		}
		if !ok {
			return dn
		}
		rest = parent
		if s := all[strings.ToLower(rest)]; s != nil {
			if explicit, _ := grants(s); explicit {
				return s.dn
			}
		}
	}
}

func removeACE(snap *model.Snapshot, dir *enrich.Directory, c Change) (Applied, error) {
	p, err := principal(snap, dir, c.Source)
	if err != nil {
		return Applied{}, err
	}
	sid, err := winsec.ParseSIDString(p.SID)
	if err != nil {
		return Applied{}, fmt.Errorf("%q n'a pas de SID", c.Source)
	}
	all := securables(snap)
	obj, err := findSecurable(all, c.Target)
	if err != nil {
		return Applied{}, err
	}
	var owner *winsec.SID
	if !snap.Domain.SID.IsZero() {
		da := snap.Domain.SID.WithRID(512)
		owner = &da
	}
	a := Applied{Change: c}
	var removed []winsec.ACE
	ownerChanged := false
	for _, raw := range obj.sds {
		r, o, err := strip(raw, sid, owner, func(winsec.ACE) bool { return true })
		if err != nil {
			return Applied{}, err
		}
		removed, ownerChanged = append(removed, r...), ownerChanged || o
	}
	if len(removed) == 0 && !ownerChanged {
		return Applied{}, fmt.Errorf("%s ne détient aucun droit en propre sur %s : rien à retirer (s'il y accède, c'est par un de ses groupes)", p.Name, obj.dn)
	}
	var explicit []winsec.ACE
	inherited := false
	for _, r := range removed {
		if r.IsInherited() {
			inherited = true
		} else {
			explicit = append(explicit, r)
		}
	}
	if inherited {
		a.Warnings = append(a.Warnings, "droit hérité : en réalité il se retire sur le conteneur parent ; la simulation ne l'ôte que de cet objet")
	}

	// Copies sur les descendants (héritage) ou les objets protégés (SDProp).
	holder := snap.Containers != nil && snap.Containers.AdminSDHolder != nil &&
		strings.EqualFold(snap.Containers.AdminSDHolder.DN, obj.dn)
	suffix := "," + strings.ToLower(obj.dn)
	copies := 0
	for key, child := range all {
		below := strings.HasSuffix(key, suffix) && !strings.Contains(strings.TrimSuffix(key, suffix)+",", ",cn=configuration,")
		protected := holder && child.adminCount
		if !below && !protected {
			continue
		}
		n := 0
		for _, raw := range child.sds {
			r, _, err := strip(raw, sid, nil, func(x winsec.ACE) bool {
				if x.IsInherited() != below {
					return false
				}
				return slices.ContainsFunc(explicit, func(e winsec.ACE) bool { return sameGrant(e, x) })
			})
			if err != nil {
				return Applied{}, err
			}
			n += len(r)
		}
		if n > 0 {
			copies++
		}
	}
	a.Description = fmt.Sprintf("droits de %s retirés sur %s : %d ACE", p.Name, obj.dn, len(removed))
	if copies > 0 {
		a.Description += fmt.Sprintf(", et leurs copies sur %d objet(s)", copies)
	}
	if ownerChanged {
		a.Description += " ; propriétaire remplacé par Domain Admins"
	}
	return a, nil
}
