// internal/drift/control.go
//
// Dérive du contrôle (v3.5 étape 2) : droits et propriétaires des objets qui
// commandent le Tier 0 (domaine, AdminSDHolder, comptes et groupes Tier 0, UO
// qui les contiennent, GPO liées à ces UO, objets AD CS).
//
// Seules les ACE explicites sont comparées : une ACE héritée vient d'un des
// conteneurs parents, eux aussi dans le périmètre, et la comparer sur chaque
// enfant répéterait le même changement des dizaines de fois.

package drift

import (
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// object est un objet de l'annuaire porteur d'un descripteur de sécurité.
type object struct {
	name string
	dn   string
	sd   []byte
}

// indexObjects indexe par clé stable (objectGUID) les objets comparables.
func indexObjects(snap *model.Snapshot) map[string]object {
	out := map[string]object{}
	add := func(o model.Object, name string) {
		out[o.Key()] = object{name: name, dn: o.DN, sd: o.SecurityDescriptor}
	}
	add(snap.Domain.Object, "domaine "+snap.Domain.DNSName)
	for _, u := range snap.Users {
		add(u.Object, u.SAMAccountName)
	}
	for _, c := range snap.Computers {
		add(c.Object, c.SAMAccountName)
	}
	for _, g := range snap.Groups {
		add(g.Object, g.SAMAccountName)
	}
	if cs := snap.Containers; cs != nil {
		for _, c := range cs.Items {
			// La racine est déjà l'objet domaine.
			if !strings.EqualFold(c.DN, snap.Domain.DN) {
				add(c.Object, c.DN)
			}
		}
		for _, g := range cs.GPOs {
			add(g.Object, gpoName(g))
		}
		if cs.AdminSDHolder != nil {
			add(*cs.AdminSDHolder, "AdminSDHolder")
		}
	}
	if a := snap.ADCS; a != nil {
		for _, t := range a.Templates {
			add(t.Object, "modèle "+t.Name)
		}
		for _, e := range a.EnrollmentServices {
			add(e.Object, "autorité "+e.CAName)
		}
		for _, c := range a.RootCAs {
			add(c.Object, "autorité racine "+c.Name)
		}
		for _, c := range a.AIACAs {
			add(c.Object, "AIA "+c.Name)
		}
		if a.NTAuth != nil {
			add(a.NTAuth.Object, "NTAuthCertificates")
		}
		for _, p := range a.IssuancePolicies {
			add(p.Object, "stratégie d'émission "+p.Name)
		}
		for _, c := range a.Containers {
			add(c, c.DN)
		}
	}
	return out
}

func gpoName(g model.GPO) string {
	name := g.DisplayName
	if name == "" {
		name = g.Name
	}
	return "GPO « " + name + " »"
}

// parentDN renvoie le DN du parent (virgules échappées comprises).
func parentDN(dn string) string {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return dn[i+1:]
		}
	}
	return ""
}

// controlScope : DN (minuscules) des conteneurs qui commandent le Tier 0, et
// clés des objets dont les droits sont comparés.
func (s *state) controlScope() (containers map[string]bool, keys map[string]bool) {
	containers, keys = map[string]bool{strings.ToLower(s.snap.Domain.DN): true}, map[string]bool{s.snap.Domain.Key(): true}
	ancestors := func(dn string) {
		for p := parentDN(dn); p != ""; p = parentDN(p) {
			containers[strings.ToLower(p)] = true
		}
	}
	for sid, a := range s.accounts {
		if s.tier0[sid] {
			keys[a.p.Key()] = true
			ancestors(a.p.DN)
		}
	}
	for _, g := range s.snap.Groups {
		if _, ok := s.members[g.SID.String()]; ok {
			keys[g.Key()] = true
			ancestors(g.DN)
		}
	}
	if cs := s.snap.Containers; cs != nil {
		linked := map[string]bool{}
		for _, c := range cs.Items {
			if containers[strings.ToLower(c.DN)] {
				if !strings.EqualFold(c.DN, s.snap.Domain.DN) {
					keys[c.Key()] = true
				}
				for _, l := range model.ParseGPLink(c.GPLink) {
					linked[strings.ToLower(l.DN)] = true
				}
			}
		}
		for _, g := range cs.GPOs {
			if linked[strings.ToLower(g.DN)] {
				keys[g.Key()] = true
			}
		}
		if cs.AdminSDHolder != nil {
			keys[cs.AdminSDHolder.Key()] = true
		}
	}
	if a := s.snap.ADCS; a != nil {
		for _, t := range a.Templates {
			keys[t.Key()] = true
		}
		for _, e := range a.EnrollmentServices {
			keys[e.Key()] = true
		}
		for _, c := range a.RootCAs {
			keys[c.Key()] = true
		}
		for _, c := range a.AIACAs {
			keys[c.Key()] = true
		}
		if a.NTAuth != nil {
			keys[a.NTAuth.Key()] = true
		}
		for _, p := range a.IssuancePolicies {
			keys[p.Key()] = true
		}
		for _, c := range a.Containers {
			keys[c.Key()] = true
		}
	}
	return containers, keys
}

func compareRights(r *Report, a, b *state, keys map[string]bool) {
	before, after := indexObjects(a.snap), indexObjects(b.snap)
	for _, k := range sortedSet(keys) {
		old, was := before[k]
		now, is := after[k]
		if !was || !is {
			continue // objet créé ou supprimé : signalé par sa catégorie
		}
		compareSD(r, b, CategoryRights, now.name, old.sd, now.sd, adRights(b))
	}
}

// rightsFormat décrit les droits d'une famille d'objets.
type rightsFormat struct {
	describe func(winsec.ACE) string
	// risky : une autorisation de ce masque permet de modifier ou de prendre
	// le contrôle (une lecture ajoutée n'est pas signalée « à vérifier »).
	risky func(winsec.AccessMask) bool
}

const adWrite = winsec.RightDSCreateChild | winsec.RightDSDeleteChild | winsec.RightDSSelf |
	winsec.RightDSWriteProperty | winsec.RightDSDeleteTree | winsec.RightDSControlAccess |
	winsec.RightDelete | winsec.RightWriteDACL | winsec.RightWriteOwner

func adRights(s *state) rightsFormat {
	return rightsFormat{
		describe: func(a winsec.ACE) string {
			out := strings.Join(a.Mask.Names(), "|")
			if !a.ObjectType.IsZero() {
				out += " sur " + s.schema.Name(a.ObjectType)
			}
			if !a.InheritedObjectType.IsZero() {
				out += " (objets " + s.schema.Name(a.InheritedObjectType) + ")"
			}
			return out
		},
		risky: func(m winsec.AccessMask) bool { return m.HasAny(adWrite) },
	}
}

// Droits d'écriture sur un fichier ou un dossier : écrire, ajouter, attributs,
// supprimer (l'enfant compris), DACL, propriétaire, GENERIC_WRITE et ALL.
const fileWrite winsec.AccessMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000

func fileRights() rightsFormat {
	return rightsFormat{
		describe: func(a winsec.ACE) string { return fmt.Sprintf("droits fichier 0x%08X", uint32(a.Mask)) },
		risky:    func(m winsec.AccessMask) bool { return m&fileWrite != 0 },
	}
}

// Droits sur une autorité (registre) : ManageCA et ManageCertificates.
func caRights() rightsFormat {
	return rightsFormat{
		describe: func(a winsec.ACE) string {
			var out []string
			for _, r := range []struct {
				bit  uint32
				name string
			}{{model.CAManageCA, "ManageCA"}, {model.CAManageCertificates, "ManageCertificates"},
				{model.CAAuditor, "Auditor"}, {model.CAOperator, "Operator"}, {model.CARead, "Read"}, {model.CAEnroll, "Enroll"}} {
				if uint32(a.Mask)&r.bit != 0 {
					out = append(out, r.name)
				}
			}
			if len(out) == 0 {
				return fmt.Sprintf("0x%08X", uint32(a.Mask))
			}
			return strings.Join(out, "|")
		},
		risky: func(m winsec.AccessMask) bool {
			return uint32(m)&(model.CAManageCA|model.CAManageCertificates|model.CAEnroll) != 0
		},
	}
}

// explicitACEs indexe les ACE non héritées par leur contenu.
func explicitACEs(d *winsec.SecurityDescriptor) map[string]winsec.ACE {
	out := map[string]winsec.ACE{}
	if d == nil || d.DACL == nil {
		return out
	}
	for _, a := range d.DACL.ACEs {
		if a.IsInherited() {
			continue
		}
		key := fmt.Sprintf("%d|%d|%d|%s|%s|%s|%s|%s", a.Type, a.Flags, a.Mask, a.ObjectType, a.InheritedObjectType,
			a.SID, hex.EncodeToString(a.ApplicationData), hex.EncodeToString(a.Raw))
		out[key] = a
	}
	return out
}

// compareSD compare deux descripteurs du même objet. Un descripteur illisible
// ou absent d'un seul côté est « non comparable ».
func compareSD(r *Report, s *state, category, object string, oldRaw, newRaw []byte, f rightsFormat) {
	if len(oldRaw) == 0 && len(newRaw) == 0 {
		return
	}
	skip := func(reason string) {
		r.NotComparable = append(r.NotComparable, Skipped{What: "droits de " + object, Reason: reason})
	}
	if len(oldRaw) == 0 || len(newRaw) == 0 {
		skip("descripteur de sécurité absent d'un des deux snapshots")
		return
	}
	old, err1 := winsec.ParseSecurityDescriptor(oldRaw)
	now, err2 := winsec.ParseSecurityDescriptor(newRaw)
	if err1 != nil || err2 != nil {
		skip("descripteur de sécurité illisible")
		return
	}
	privileged := func(sid winsec.SID) bool { return s.dir.Lookup(sid).Privileged }
	trustee := func(sid winsec.SID) string { return s.name(sid.String()) }

	if old.Owner != nil && now.Owner != nil && !old.Owner.Equal(*now.Owner) {
		r.Changes = append(r.Changes, Change{Category: category, Kind: KindModified, Object: object, Field: "propriétaire",
			Before: trustee(*old.Owner), After: trustee(*now.Owner), Risk: !privileged(*now.Owner)})
	}
	if old.IsDACLProtected() != now.IsDACLProtected() {
		r.Changes = append(r.Changes, Change{Category: category, Kind: KindModified, Object: object, Field: "héritage des droits bloqué",
			Before: yesNo(old.IsDACLProtected()), After: yesNo(now.IsDACLProtected()), Risk: !now.IsDACLProtected()})
	}
	if old.HasUnprotectiveDACL() != now.HasUnprotectiveDACL() {
		r.Changes = append(r.Changes, Change{Category: category, Kind: KindModified, Object: object, Field: "DACL absente (tout est permis)",
			Before: yesNo(old.HasUnprotectiveDACL()), After: yesNo(now.HasUnprotectiveDACL()), Risk: now.HasUnprotectiveDACL()})
	}
	before, after := explicitACEs(old), explicitACEs(now)
	describe := func(a winsec.ACE) string {
		verb := "autorise "
		if a.Type.IsDeny() {
			verb = "refuse "
		}
		return verb + f.describe(a)
	}
	for _, k := range unionKeys(before, after) {
		o, was := before[k]
		n, is := after[k]
		switch {
		case is && !was:
			r.Changes = append(r.Changes, Change{Category: category, Kind: KindAdded, Object: object, SID: n.SID.String(),
				Field: trustee(n.SID), After: describe(n), Risk: n.Type.IsAllow() && f.risky(n.Mask) && !privileged(n.SID)})
		case was && !is:
			r.Changes = append(r.Changes, Change{Category: category, Kind: KindRemoved, Object: object, SID: o.SID.String(),
				Field: trustee(o.SID), Before: describe(o), Risk: o.Type.IsDeny()})
		}
	}
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// listChanges compare deux listes et ajoute un changement par valeur.
func listChanges(r *Report, category, object, field string, before, after []string, riskAdded, riskRemoved bool) {
	for _, v := range difference(after, before) {
		r.Changes = append(r.Changes, Change{Category: category, Kind: KindAdded, Object: object, Field: field, After: v, Risk: riskAdded})
	}
	for _, v := range difference(before, after) {
		r.Changes = append(r.Changes, Change{Category: category, Kind: KindRemoved, Object: object, Field: field, Before: v, Risk: riskRemoved})
	}
}

func modified(r *Report, category, object, field, before, after string, risk bool) {
	if before != after {
		r.Changes = append(r.Changes, Change{Category: category, Kind: KindModified, Object: object, Field: field, Before: before, After: after, Risk: risk})
	}
}

func joined(v []string) string {
	s := slices.Clone(v)
	sort.Strings(s)
	return strings.Join(s, ", ")
}
