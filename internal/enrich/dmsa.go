// internal/enrich/dmsa.go
//
// Création de dMSA hors Tier 0 (collection dmsa_creators, v2.4). Depuis
// Windows Server 2025, qui peut créer un dMSA et écrire sur un compte peut
// s'en faire le successeur (BadSuccessor, CVE-2025-53779 : le correctif exige
// désormais les deux droits, il ne supprime pas l'abus). La collection est
// vide si le schéma n'a pas la classe dMSA ou si aucun DC n'est en 2025.
package enrich

import (
	"sort"
	"strconv"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// build2025 : premier numéro de build de Windows Server 2025.
const build2025 = 26100

const dmsaClass = "msDS-DelegatedManagedServiceAccount"

// DMSACreator est un principal hors Tier 0 autorisé à créer un dMSA dans un
// conteneur, ou un conteneur dont la DACL n'a pas été lue (Unread).
type DMSACreator struct {
	Name        string `json:"name" expr:"name"` // « conteneur / principal »
	Container   string `json:"container" expr:"container"`
	ContainerDN string `json:"containerDn" expr:"containerDn"`
	Trustee     string `json:"trustee" expr:"trustee"`
	TrusteeSID  string `json:"trusteeSid" expr:"trusteeSid"`
	OpenToAll   bool   `json:"openToAll" expr:"openToAll"`
	// Right : « contrôle total » ou « création d'objets ».
	Right  string `json:"right" expr:"right"`
	Unread bool   `json:"unread" expr:"unread"`
}

// has2025DC : au moins un contrôleur de domaine actif sous Windows Server 2025.
func has2025DC(computers []Computer) bool {
	for _, c := range computers {
		if !c.DomainController || !c.Enabled {
			continue
		}
		if m := osVersionPattern.FindStringSubmatch(c.OperatingSystemVersion); m != nil {
			if build, err := strconv.Atoi(m[3]); err == nil && build >= build2025 {
				return true
			}
		}
	}
	return false
}

func enrichDMSACreators(snap *model.Snapshot, d *Directory, t *Tiering,
	users []User, computers []Computer, groups []Group) []DMSACreator {
	out := []DMSACreator{}
	if snap.Schema == nil || snap.Containers == nil || !has2025DC(computers) {
		return out
	}
	classes := map[string]winsec.GUID{}
	for _, c := range snap.Schema.Classes {
		classes[strings.ToLower(c.Name)] = c.SchemaIDGUID
	}
	dmsa, ok := classes[strings.ToLower(dmsaClass)]
	if !ok {
		return out
	}
	containerClass := func(g winsec.GUID) bool {
		return g == classes["organizationalunit"] || g == classes["container"]
	}
	tiers := map[string]string{}
	for _, u := range users {
		tiers[u.SID] = u.Tier
	}
	for _, c := range computers {
		tiers[c.SID] = c.Tier
	}
	for _, g := range groups {
		tiers[g.SID] = g.Tier
	}

	type target struct {
		dn string
		sd []byte
	}
	targets := []target{{snap.Domain.DN, snap.Domain.SecurityDescriptor}}
	for _, c := range snap.Containers.Items {
		if !strings.EqualFold(c.DN, snap.Domain.DN) {
			targets = append(targets, target{c.DN, c.SecurityDescriptor})
		}
	}
	for _, tg := range targets {
		name := firstRDN(tg.dn)
		desc, err := winsec.ParseSecurityDescriptor(tg.sd)
		if err != nil || desc.DACL == nil {
			out = append(out, DMSACreator{Name: name, Container: name, ContainerDN: tg.dn, Unread: true})
			continue
		}
		seen := map[string]bool{}
		for _, a := range desc.DACL.ACEs {
			if !a.Type.IsAllow() || a.Type.IsCallback() || a.IsInherited() || isPlaceholder(a.SID) {
				continue
			}
			mask := a.Mask.Normalize()
			full := mask.Has(winsec.DSGenericAll)
			if !full && (!mask.HasAny(winsec.RightDSCreateChild) || a.HasObjectType() && a.ObjectType != dmsa) {
				continue
			}
			// L'ACE vaut ici, ou sur les UO et conteneurs descendants.
			here := a.Flags&winsec.ACEFlagInheritOnly == 0
			below := a.Flags&winsec.ACEFlagContainerInherit != 0 &&
				(!a.HasInheritedObjectType() || containerClass(a.InheritedObjectType))
			if !here && !below {
				continue
			}
			p := d.Lookup(a.SID)
			if p.Privileged || forestTier0(a.SID) || d.defaultTrustee(a.SID) || serviceIdentity(a.SID) ||
				tiers[p.SID] == Tier0 || defaultDNSDelegation(tg.dn, p.Name) || seen[p.SID] {
				continue
			}
			seen[p.SID] = true
			right := "création d'objets"
			if full {
				right = delegFullControl
			}
			out = append(out, DMSACreator{Name: name + " / " + p.Name, Container: name, ContainerDN: tg.dn,
				Trustee: p.Name, TrusteeSID: p.SID, OpenToAll: p.LowPrivileged, Right: right})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// serviceIdentity : identités du système lui-même (contrôleurs de domaine,
// SYSTEM, services locaux), qu'un utilisateur ne peut pas incarner.
func serviceIdentity(sid winsec.SID) bool {
	switch sid.String() {
	case "S-1-5-9", "S-1-5-18", "S-1-5-19", "S-1-5-20":
		return true
	}
	return false
}
