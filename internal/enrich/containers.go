// internal/enrich/containers.go
//
// Graphe structurel des chemins de contrôle (source ldap_containers) : les
// conteneurs, les GPO et AdminSDHolder deviennent des nœuds, reliés aux objets
// qu'ils permettent de contrôler sans toucher à leurs propres ACL.
//
//	héritage   contrôle total d'un conteneur (GenericAll, WriteDacl, WriteOwner,
//	           propriétaire) => une ACE héritable posée sur le conteneur atteint
//	           chaque enfant dont la DACL n'est pas protégée (SE_DACL_PROTECTED),
//	           puis, de proche en proche, tout le sous-arbre ;
//	liaison    écriture de gPLink sur une UO (ou contrôle total) => une GPO liée
//	           en mode « appliqué » s'exécute sur chaque utilisateur et ordinateur
//	           du sous-arbre, blocage d'héritage compris ;
//	GPO        modification d'une GPO (contrôle total ou écriture des
//	           propriétés) => exécution sur les utilisateurs ou ordinateurs où
//	           elle s'applique, selon ses liens, leur état, le blocage d'héritage
//	           et les parties désactivées de la GPO ;
//	AdminSDHolder  Tier 0 en soi : SDProp recopie sa DACL sur tous les comptes
//	           et groupes protégés.
//
// Les droits sur les fichiers de la GPO dans SYSVOL ne sont pas vus ici (Phase
// 9c) : seule la partie annuaire de la GPO est analysée.
package enrich

import (
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Natures des nœuds structurels.
const (
	KindOU            = "ou"
	KindContainer     = "container"
	KindGPO           = "gpo"
	KindGPLink        = "gplink" // capacité à lier une GPO à une UO
	KindAdminSDHolder = "adminsdholder"
)

// Natures des arêtes (ControlEdge.Kind).
const (
	EdgeRights  = ""        // droits d'un trustee sur un objet
	EdgeMember  = "member"  // appartenance à un groupe (chemins uniquement)
	EdgeInherit = "inherit" // le conteneur transmet ses ACL à l'enfant
	EdgeGPLink  = "gplink"  // une GPO liée à l'UO s'appliquerait à l'objet
	EdgeGPO     = "gpo"     // la GPO s'applique à l'objet
	EdgeImplies = "implies" // contrôle total d'une UO => liaison de GPO (pas affiché)
)

// fullControl : droits qui permettent de réécrire la DACL d'un conteneur.
var fullControl = []string{CtlGenericAll, CtlWriteDACL, CtlWriteOwner, CtlOwner}

func hasFullControl(rights []string) bool {
	for _, r := range rights {
		if contains(fullControl, r) {
			return true
		}
	}
	return false
}

// containerGraph regroupe les cibles d'ACL et les arêtes structurelles.
type containerGraph struct {
	targets []controlTarget
	edges   []ControlEdge
	// examined et warnings : dossiers SYSVOL analysés (sysvol.go).
	examined int
	warnings []string
}

// containerInfo garde ce qu'il faut pour évaluer la portée des GPO.
type containerInfo struct {
	node      *Principal // nil pour la racine du domaine
	ou        bool
	links     []model.GPOLink
	blocksInh bool
}

// containerGraph construit les nœuds et arêtes structurels. Sans collecte des
// conteneurs, il est vide.
func (d *Directory) containerGraph(snap *model.Snapshot) containerGraph {
	var g containerGraph
	cs := snap.Containers
	if cs == nil {
		return g
	}
	domDN := strings.ToLower(snap.Domain.DN)

	infos := map[string]*containerInfo{} // DN en minuscules
	gplink := map[string]*Principal{}
	for _, c := range cs.Items {
		key := strings.ToLower(c.DN)
		info := &containerInfo{links: model.ParseGPLink(c.GPLink), blocksInh: c.BlocksInheritance()}
		infos[key] = info
		if key == domDN {
			continue // le domaine est déjà un nœud (DomainNode)
		}
		info.ou = c.HasClass("organizationalUnit")
		kind := KindContainer
		if info.ou {
			kind = KindOU
		}
		node := &Principal{SID: "dn:" + key, Name: firstRDN(c.DN), DN: c.DN, Kind: kind, Enabled: true}
		info.node = node
		if info.ou {
			gl := &Principal{SID: "gplink:" + key, Name: node.Name, DN: c.DN, Kind: KindGPLink, Enabled: true}
			gplink[key] = gl
			g.edges = append(g.edges, ControlEdge{Trustee: node, Target: gl, Kind: EdgeImplies})
			g.targets = append(g.targets, controlTarget{p: node, sd: c.SecurityDescriptor, retarget: ouRetarget(gl)})
		} else {
			g.targets = append(g.targets, controlTarget{p: node, sd: c.SecurityDescriptor, keep: hasFullControl})
		}
	}

	gpos := map[string]*Principal{}
	gpoFlags := map[string]int{}
	for _, o := range cs.GPOs {
		key := strings.ToLower(o.DN)
		name := o.DisplayName
		if name == "" {
			name = o.Name
		}
		node := &Principal{SID: "gpo:" + key, Name: name, DN: o.DN, Kind: KindGPO, Enabled: true}
		gpos[key], gpoFlags[key] = node, o.Flags
		g.targets = append(g.targets, controlTarget{p: node, sd: o.SecurityDescriptor})
		if es, ok, w := d.sysvolEdges(node, o.Sysvol); ok {
			g.edges = append(g.edges, es...)
			g.examined++
			g.warnings = append(g.warnings, w...)
		}
	}

	var holder *Principal
	if h := cs.AdminSDHolder; h != nil {
		holder = &Principal{SID: "dn:" + strings.ToLower(h.DN), Name: "AdminSDHolder", DN: h.DN,
			Kind: KindAdminSDHolder, Enabled: true, Privileged: true}
		g.targets = append(g.targets, controlTarget{p: holder, sd: h.SecurityDescriptor, keep: hasFullControl})
	}

	// Héritage des ACL : parent -> enfant dont la DACL n'est pas protégée.
	inherit := func(dn string, sd []byte, child *Principal) {
		if child == nil || !inheritsDACL(sd) {
			return
		}
		parent := strings.ToLower(parentDN(dn))
		if info := infos[parent]; info != nil && info.node != nil {
			g.edges = append(g.edges, ControlEdge{Trustee: info.node, Target: child, Kind: EdgeInherit})
		}
	}
	for _, u := range snap.Users {
		inherit(u.DN, u.SecurityDescriptor, d.Lookup(u.SID))
	}
	for _, c := range snap.Computers {
		inherit(c.DN, c.SecurityDescriptor, d.Lookup(c.SID))
	}
	for _, gr := range snap.Groups {
		inherit(gr.DN, gr.SecurityDescriptor, d.Lookup(gr.SID))
	}
	for _, c := range cs.Items {
		if info := infos[strings.ToLower(c.DN)]; info != nil {
			inherit(c.DN, c.SecurityDescriptor, info.node)
		}
	}
	for _, o := range cs.GPOs {
		inherit(o.DN, o.SecurityDescriptor, gpos[strings.ToLower(o.DN)])
	}
	if holder != nil {
		inherit(holder.DN, cs.AdminSDHolder.SecurityDescriptor, holder)
	}

	// Portée des GPO sur les utilisateurs et les ordinateurs.
	reach := func(dn string, target *Principal, disabledFlag int) {
		if target == nil {
			return
		}
		seen := map[string]bool{}
		blocked := false
		for cur := parentDN(dn); cur != ""; cur = parentDN(cur) {
			key := strings.ToLower(cur)
			info := infos[key]
			if info == nil {
				if key == domDN {
					break
				}
				continue
			}
			if gl := gplink[key]; gl != nil {
				g.edges = append(g.edges, ControlEdge{Trustee: gl, Target: target, Kind: EdgeGPLink})
			}
			for _, l := range info.links {
				lk := strings.ToLower(l.DN)
				gpo := gpos[lk]
				if gpo == nil || l.Disabled || (blocked && !l.Enforced) || seen[lk] || gpoFlags[lk]&disabledFlag != 0 {
					continue
				}
				seen[lk] = true
				g.edges = append(g.edges, ControlEdge{Trustee: gpo, Target: target, Kind: EdgeGPO})
			}
			if info.blocksInh {
				blocked = true
			}
			if key == domDN {
				break
			}
		}
	}
	for _, u := range snap.Users {
		reach(u.DN, d.Lookup(u.SID), model.GPOFlagUserDisabled)
	}
	for _, c := range snap.Computers {
		reach(c.DN, d.Lookup(c.SID), model.GPOFlagComputerDisabled)
	}
	return g
}

// ouRetarget : sur une UO, le contrôle total vise le nœud UO (héritage et
// liaison) ; l'écriture de gPLink ou de toutes les propriétés ne permet que de
// lier une GPO.
func ouRetarget(gl *Principal) func(ControlEdge) (ControlEdge, bool) {
	return func(e ControlEdge) (ControlEdge, bool) {
		if hasFullControl(e.Rights) {
			return e, true
		}
		if contains(e.Rights, CtlWriteGPLink) || contains(e.Rights, CtlGenericWrite) {
			e.Target = gl
			return e, true
		}
		return e, false
	}
}

// inheritsDACL indique si la DACL reçoit les ACE héritables de son parent.
// Un descripteur absent ou illisible compte comme protégé (aucune arête).
func inheritsDACL(sd []byte) bool {
	if len(sd) == 0 {
		return false
	}
	desc, err := winsec.ParseSecurityDescriptor(sd)
	if err != nil {
		return false
	}
	return desc.Control&winsec.SEDACLProtected == 0
}

// splitRDN renvoie l'indice de la première virgule non échappée du DN (-1 si
// aucune). Les échappements LDAP (« \, », « \5C ») sont respectés.
func splitRDN(dn string) int {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return i
		}
	}
	return -1
}

// parentDN renvoie le DN du parent ("" pour un DN à un seul composant).
func parentDN(dn string) string {
	i := splitRDN(dn)
	if i < 0 {
		return ""
	}
	return strings.TrimLeft(dn[i+1:], " ")
}

// firstRDN renvoie le premier composant du DN (« OU=Tier0 »).
func firstRDN(dn string) string {
	if i := splitRDN(dn); i >= 0 {
		return dn[:i]
	}
	return dn
}
