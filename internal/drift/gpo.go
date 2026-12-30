// internal/drift/gpo.go
//
// Dérive des GPO qui s'appliquent au Tier 0 : liens et blocage d'héritage des
// conteneurs du périmètre, état, contenu et droits SYSVOL des GPO liées.

package drift

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

func compareGPOs(r *Report, a, b *state, containers, keys map[string]bool) {
	oldSet, newSet := a.snap.Containers, b.snap.Containers
	names := map[string]string{}
	for _, cs := range []*model.Containers{oldSet, newSet} {
		for _, g := range cs.GPOs {
			names[strings.ToLower(g.DN)] = gpoName(g)
		}
	}
	name := func(dn string) string {
		if n := names[dn]; n != "" {
			return n
		}
		return dn
	}

	index := func(cs *model.Containers) map[string]model.Container {
		out := map[string]model.Container{}
		for _, c := range cs.Items {
			out[strings.ToLower(c.DN)] = c
		}
		return out
	}
	oldItems, newItems := index(oldSet), index(newSet)
	for _, dn := range sortedSet(containers) {
		old, was := oldItems[dn]
		now, is := newItems[dn]
		if !was && !is {
			continue
		}
		where := now.DN
		if !is {
			where = old.DN
		}
		links := func(c model.Container) (map[string]string, []string) {
			m, order := map[string]string{}, []string{}
			for _, l := range model.ParseGPLink(c.GPLink) {
				k := strings.ToLower(l.DN)
				state := "actif"
				if l.Disabled {
					state = "désactivé"
				}
				if l.Enforced {
					state += ", appliqué"
				}
				m[k] = state
				order = append(order, k)
			}
			return m, order
		}
		lo, oo := links(old)
		ln, on := links(now)
		changed := false
		for _, k := range unionKeys(lo, ln) {
			before, had := lo[k]
			after, has := ln[k]
			c := Change{Category: CategoryGPO, Object: where, Field: "lien vers " + name(k), Risk: true}
			switch {
			case has && !had:
				c.Kind, c.After = KindAdded, after
			case had && !has:
				c.Kind, c.Before = KindRemoved, before
			case before != after:
				c.Kind, c.Before, c.After = KindModified, before, after
			default:
				continue
			}
			changed = true
			r.Changes = append(r.Changes, c)
		}
		if !changed && strings.Join(oo, "|") != strings.Join(on, "|") {
			modified(r, CategoryGPO, where, "ordre des liens (priorité)", gpoList(oo, name), gpoList(on, name), true)
		}
		modified(r, CategoryGPO, where, "héritage des GPO bloqué", yesNo(old.BlocksInheritance()), yesNo(now.BlocksInheritance()), true)
	}

	gpos := func(cs *model.Containers) map[string]model.GPO {
		out := map[string]model.GPO{}
		for _, g := range cs.GPOs {
			out[g.Key()] = g
		}
		return out
	}
	before, after := gpos(oldSet), gpos(newSet)
	both := func(source string) bool { return a.snap.Meta.HasSource(source) && b.snap.Meta.HasSource(source) }
	for _, k := range sortedSet(keys) {
		old, was := before[k]
		now, is := after[k]
		if !was || !is {
			continue
		}
		label := gpoName(now)
		modified(r, CategoryGPO, label, "nom", gpoName(old), label, false)
		modified(r, CategoryGPO, label, "parties désactivées", gpoFlags(old.Flags), gpoFlags(now.Flags), true)
		detailed := false
		if both(model.SourceSMBGPOContent) {
			detailed = compareContent(r, b, label, old.Content, now.Content)
		}
		// La version de la GPO augmente à chaque modification : elle révèle
		// aussi ce que le snapshot ne détaille pas (contenu d'un script…).
		if old.Version != now.Version && !detailed {
			modified(r, CategoryGPO, label, "version (contenu modifié, non détaillé)", fmt.Sprint(old.Version), fmt.Sprint(now.Version), true)
		}
		if both(model.SourceSMBSysvol) {
			compareSysvol(r, b, label, old.Sysvol, now.Sysvol)
		}
	}
}

func gpoList(dns []string, name func(string) string) string {
	out := make([]string, len(dns))
	for i, d := range dns {
		out[i] = name(d)
	}
	return strings.Join(out, " > ")
}

func gpoFlags(f int) string {
	switch f & 3 {
	case model.GPOFlagUserDisabled:
		return "utilisateur"
	case model.GPOFlagComputerDisabled:
		return "ordinateur"
	case 3:
		return "utilisateur et ordinateur"
	}
	return "aucune"
}

// compareContent renvoie vrai si au moins un écart de contenu a été détaillé.
func compareContent(r *Report, s *state, label string, old, now *model.GPOContent) bool {
	if old == nil && now == nil {
		return false
	}
	for _, c := range []*model.GPOContent{old, now} {
		if c != nil && (c.Error != "" || c.Truncated) {
			r.NotComparable = append(r.NotComparable, Skipped{What: "contenu de " + label, Reason: "lecture partielle ou en échec"})
			return false
		}
	}
	if old == nil {
		old = &model.GPOContent{}
	}
	if now == nil {
		now = &model.GPOContent{}
	}
	n := len(r.Changes)
	rights := func(c *model.GPOContent) []string {
		var out []string
		for _, u := range c.UserRights {
			trustees := make([]string, len(u.Trustees))
			for i, t := range u.Trustees {
				if sid := strings.TrimPrefix(t, "*"); strings.HasPrefix(sid, "S-") {
					t = s.name(sid)
				}
				trustees[i] = t
			}
			out = append(out, u.Right+" = "+joined(trustees))
		}
		return out
	}
	list := func(field string, before, after []string) {
		listChanges(r, CategoryGPO, label, field, before, after, true, true)
	}
	list("droit d'utilisateur", rights(old), rights(now))
	list("groupe restreint", jsonList(old.RestrictedGroups), jsonList(now.RestrictedGroups))
	list("groupe local (préférence)", jsonList(old.LocalGroups), jsonList(now.LocalGroups))
	list("valeur de registre", jsonList(old.RegistryValues), jsonList(now.RegistryValues))
	list("service", jsonList(old.Services), jsonList(now.Services))
	list("audit avancé", jsonList(old.AuditPolicy), jsonList(now.AuditPolicy))
	list("stratégie Kerberos", jsonList(one(old.KerberosPolicy)), jsonList(one(now.KerberosPolicy)))
	list("audit de base", jsonList(one(old.LegacyAudit)), jsonList(one(now.LegacyAudit)))
	list("mot de passe de préférence", jsonList(old.Passwords), jsonList(now.Passwords))
	list("identifiant dans un script", jsonList(old.Secrets), jsonList(now.Secrets))
	modified(r, CategoryGPO, label, "nombre de scripts", fmt.Sprint(old.Scripts), fmt.Sprint(now.Scripts), true)
	modified(r, CategoryGPO, label, "nombre de fichiers de paramètres", fmt.Sprint(old.Files), fmt.Sprint(now.Files), true)
	return len(r.Changes) > n
}

func one[T any](v T) []T { return []T{v} }

// jsonList encode chaque élément en JSON compact (les valeurs nulles sont
// écartées).
func jsonList[T any](v []T) []string {
	var out []string
	for _, e := range v {
		b, err := json.Marshal(e)
		if err == nil && string(b) != "null" {
			out = append(out, string(b))
		}
	}
	return out
}

func compareSysvol(r *Report, s *state, label string, old, now *model.SysvolACL) {
	if old == nil && now == nil {
		return
	}
	if old == nil || now == nil || old.Error != "" || now.Error != "" || old.Truncated || now.Truncated {
		r.NotComparable = append(r.NotComparable, Skipped{What: "droits SYSVOL de " + label, Reason: "dossier absent, partiel ou illisible dans un des deux snapshots"})
		return
	}
	compareSD(r, s, CategoryGPO, label+" (SYSVOL)", old.SecurityDescriptor, now.SecurityDescriptor, fileRights())
	entries := func(a *model.SysvolACL) map[string][]byte {
		out := map[string][]byte{}
		for _, e := range a.Entries {
			out[e.Path] = e.SecurityDescriptor
		}
		return out
	}
	before, after := entries(old), entries(now)
	for _, p := range unionKeys(before, after) {
		object := label + " (SYSVOL, " + p + ")"
		switch {
		case before[p] != nil && after[p] != nil:
			compareSD(r, s, CategoryGPO, object, before[p], after[p], fileRights())
		case after[p] != nil:
			r.Changes = append(r.Changes, Change{Category: CategoryGPO, Kind: KindAdded, Object: object, Field: "permissions propres", Risk: true})
		default:
			r.Changes = append(r.Changes, Change{Category: CategoryGPO, Kind: KindRemoved, Object: object, Field: "permissions propres"})
		}
	}
}
