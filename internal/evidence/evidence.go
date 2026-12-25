// internal/evidence/evidence.go
//
// Preuves et surveillance par chemin ouvert (« rempart export ») : pour chaque
// chemin certain vers le Tier 0, un test Pester qui échoue tant que le chemin
// reste ouvert, et des règles Sigma qui signalent son utilisation.
package evidence

import (
	"slices"
	"strings"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// step est un pas d'un chemin, avec de quoi le vérifier et le surveiller.
type step struct {
	member bool // appartenance directe ; sinon droits sur un objet
	// checkable : le pas se lit dans l'annuaire (groupe ou DACL d'un objet).
	// Sinon il est supposé toujours présent.
	checkable bool
	label     string
	from, to  *enrich.Principal
	guid      string   // objectGUID de l'objet cible
	guids     []string // attributs et droits étendus dont l'écriture compte
	dcsync    bool
}

// path est un chemin certain vers le Tier 0.
type path struct {
	source, target string
	steps          []step
}

// Set est ce qui se génère à partir d'un snapshot.
type Set struct {
	Domain string
	paths  []path
	// subjects : par SID de détenteur, les comptes non privilégiés qui
	// exercent ses droits (lui-même, ou ses membres).
	subjects map[string][]string
	graph    enrich.Graph
}

// Paths est le nombre de chemins ouverts.
func (s *Set) Paths() int { return len(s.paths) }

// Checkable est le nombre de chemins qu'un test peut déclarer fermés.
func (s *Set) Checkable() int {
	n := 0
	for _, p := range s.paths {
		if slices.ContainsFunc(p.steps, func(x step) bool { return x.checkable }) {
			n++
		}
	}
	return n
}

// Build rassemble les chemins certains du résultat d'enrichissement.
func Build(snap *model.Snapshot, er *enrich.Result) *Set {
	nodes := map[string]*enrich.Principal{}
	accounts := er.Directory.Principals()
	for _, p := range accounts {
		nodes[p.SID] = p
	}
	edges := map[[2]string][]string{} // droits par (détenteur, cible)
	for _, list := range [][]enrich.ControlEdge{er.ControlEdges, er.HopEdges} {
		for _, e := range list {
			nodes[e.Trustee.SID], nodes[e.Target.SID] = e.Trustee, e.Target
			if e.Tech == "" && e.Kind == enrich.EdgeRights && !e.Conditional {
				k := [2]string{e.Trustee.SID, e.Target.SID}
				edges[k] = append(edges[k], e.Rights...)
			}
		}
	}
	objects := objectsByDN(snap)

	s := &Set{Domain: snap.Domain.DNSName, subjects: map[string][]string{}, graph: er.AttackGraph()}
	seen := map[string]bool{}
	for _, list := range [][]enrich.ControlPath{er.ControlPaths, er.AttackPaths} {
		for _, cp := range list {
			if cp.Conditional {
				continue
			}
			p := path{source: cp.Name, target: cp.Target}
			key := ""
			for _, h := range cp.Chain {
				key += h.FromSID + ">" + h.ToSID + "/" + h.Kind + h.Tech + ";"
				from, to := nodes[h.FromSID], nodes[h.ToSID]
				// Héritage, portée d'une GPO : conséquences d'un autre pas.
				if from == nil || to == nil || (h.Tech == "" && h.Kind != "member" && h.Kind != "rights") {
					continue
				}
				x := step{from: from, to: to, label: h.From + " -> " + h.To}
				switch {
				case h.Tech != "":
					x.label += " (" + h.Tech + ")"
				case h.Kind == "member":
					x.member, x.checkable = true, from.DN != "" && strings.HasPrefix(to.SID, "S-1-")
				default:
					rights := edges[[2]string{h.FromSID, h.ToSID}]
					x.dcsync = slices.Contains(rights, enrich.CtlDCSync)
					o := objects[strings.ToLower(to.DN)]
					// Un droit porté par SYSVOL ou par la liste des lecteurs
					// d'un gMSA ne se lit pas dans la DACL de l'objet.
					x.checkable = to.DN != "" && strings.HasPrefix(from.SID, "S-1-") &&
						!slices.ContainsFunc(rights, func(r string) bool {
							return strings.HasPrefix(r, "SYSVOL") || r == enrich.CtlReadGMSAPassword
						})
					x.guid, x.guids = o.guid, guidsFor(to.Kind, from.SID, o.sd)
				}
				p.steps = append(p.steps, x)
				if _, ok := s.subjects[from.SID]; !ok {
					s.subjects[from.SID] = holders(er.Directory, accounts, from)
				}
			}
			if len(p.steps) > 0 && !seen[key] {
				seen[key] = true
				s.paths = append(s.paths, p)
			}
		}
	}
	slices.SortStableFunc(s.paths, func(a, b path) int {
		return strings.Compare(a.source+"\x00"+a.target, b.source+"\x00"+b.target)
	})
	return s
}

// holders liste les comptes non privilégiés qui agissent avec les droits de p.
// Vide pour un principal ouvert à tous ou un groupe sans membre : la
// surveillance ne filtre alors pas l'auteur.
func holders(dir *enrich.Directory, accounts []*enrich.Principal, p *enrich.Principal) []string {
	if p.Kind == enrich.KindUser || p.Kind == enrich.KindComputer {
		return []string{p.SID}
	}
	var out []string
	for _, a := range accounts {
		if (a.Kind == enrich.KindUser || a.Kind == enrich.KindComputer) && !a.Privileged && a.Enabled &&
			slices.Contains(dir.GroupsOf(a.SID), p.SID) {
			out = append(out, a.SID)
		}
	}
	slices.Sort(out)
	return out
}

type object struct {
	guid string
	sd   []byte
}

func objectsByDN(snap *model.Snapshot) map[string]object {
	out := map[string]object{}
	add := func(o model.Object) {
		guid := ""
		if o.GUID != (winsec.GUID{}) {
			guid = o.GUID.String()
		}
		out[strings.ToLower(o.DN)] = object{guid, o.SecurityDescriptor}
	}
	for _, u := range snap.Users {
		add(u.Object)
	}
	for _, c := range snap.Computers {
		add(c.Object)
	}
	for _, g := range snap.Groups {
		add(g.Object)
	}
	add(snap.Domain.Object)
	if cs := snap.Containers; cs != nil {
		for _, i := range cs.Items {
			add(i.Object)
		}
		for _, g := range cs.GPOs {
			add(g.Object)
		}
		if cs.AdminSDHolder != nil {
			add(*cs.AdminSDHolder)
		}
	}
	return out
}

// guidsFor : les attributs et droits étendus abusables sur cette nature
// d'objet, plus ceux des ACE d'écriture que le détenteur a aujourd'hui (jeux
// de propriétés, mot de passe LAPS).
func guidsFor(kind, sid string, sd []byte) []string {
	var list []winsec.GUID
	switch kind {
	case enrich.KindUser:
		list = []winsec.GUID{winsec.RightUserForceChangePassword, winsec.AttrKeyCredentialLink,
			winsec.AttrServicePrincipalName, winsec.AttrGroupMSAMembership}
	case enrich.KindComputer:
		list = []winsec.GUID{winsec.RightUserForceChangePassword, winsec.AttrKeyCredentialLink,
			winsec.AttrServicePrincipalName, winsec.AttrAllowedToActOnBehalfOfOther}
	case enrich.KindGroup:
		list = []winsec.GUID{winsec.AttrMember} // même GUID que Self-Membership
	case enrich.KindDomain:
		list = []winsec.GUID{winsec.RightDSReplicationGetChangesAll, winsec.AttrGPLink}
	case enrich.KindOU:
		list = []winsec.GUID{winsec.AttrGPLink}
	}
	if desc, err := winsec.ParseSecurityDescriptor(sd); err == nil && desc.DACL != nil {
		write := winsec.RightDSWriteProperty | winsec.RightDSSelf | winsec.RightDSControlAccess
		for _, a := range desc.DACL.ACEs {
			if a.Type.IsAllow() && a.SID.String() == sid && a.Mask&write != 0 && a.ObjectType != (winsec.GUID{}) &&
				a.ObjectType != winsec.RightDSReplicationGetChanges {
				list = append(list, a.ObjectType)
			}
		}
	}
	out := make([]string, 0, len(list))
	for _, g := range list {
		out = append(out, g.String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}
