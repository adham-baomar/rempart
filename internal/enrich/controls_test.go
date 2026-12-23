// internal/enrich/controls_test.go
//
// Arêtes de contrôle et chemins vers le Tier 0 sur le domaine simulé corp.test :
//   - svc_pki : DCSync sur le domaine (chemin direct) ;
//   - Helpdesk : ForceChangePassword sur Administrator (direct) ;
//   - Domain Users : AddMember sur IT Ops, qui a WriteDacl sur Domain Admins
//     (chemin indirect, ouvert à tous) ;
//   - alice : propriétaire de WEB01$ (arête sans issue) et membre de Helpdesk :
//     son chemin passe par son appartenance ;
//   - refus explicite qui annule une autorisation ;
//   - Domain Admins (Tier 0) : contrôle attendu, ignoré.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestControlEdgesAndPaths(t *testing.T) {
	snap := testSnapshot(t)
	sidHelp, sidIT, sidWeb, sidDeny := dom.WithRID(3200), dom.WithRID(3201), dom.WithRID(1300), dom.WithRID(3202)
	snap.Groups = append(snap.Groups,
		group("Helpdesk", sidHelp, dn("alice")),
		group("IT Ops", sidIT),
		group("Denied Ops", sidDeny),
	)
	cr := func(sid winsec.SID, right winsec.GUID) winsec.ACE {
		return allowObj(sid, winsec.RightDSControlAccess, right)
	}
	full := allow(sidDA, winsec.DSGenericAll)

	snap.Domain.SecurityDescriptor = sd(t, sidBA, full,
		cr(sidSvc, winsec.RightDSReplicationGetChanges), cr(sidSvc, winsec.RightDSReplicationGetChangesAll),
		cr(sidAlice, winsec.RightDSReplicationGetChanges)) // une seule des deux : pas de DCSync
	snap.Users[1].SecurityDescriptor = sd(t, sidDA, full, cr(sidHelp, winsec.RightUserForceChangePassword)) // Administrator
	denyWP := winsec.ACE{Type: winsec.ACETypeAccessDeniedObject, Mask: winsec.RightDSWriteProperty, SID: sidDeny,
		ObjectFlags: winsec.ACEObjectTypePresent, ObjectType: winsec.AttrMember}
	for i := range snap.Groups {
		switch {
		case snap.Groups[i].SID.Equal(sidDA):
			snap.Groups[i].SecurityDescriptor = sd(t, sidDA, full, allow(sidIT, winsec.RightWriteDACL),
				// Domain Admins se contrôle lui-même : ignoré (Tier 0).
				allow(sidDA, winsec.DSGenericAll))
		case snap.Groups[i].SID.Equal(sidIT):
			snap.Groups[i].SecurityDescriptor = sd(t, sidDA, full,
				allowObj(sidDU, winsec.RightDSWriteProperty, winsec.AttrMember),
				denyWP, allowObj(sidDeny, winsec.RightDSWriteProperty, winsec.AttrMember))
		}
	}
	snap.Computers = []model.Computer{{
		Principal: model.Principal{Object: model.Object{DN: "CN=WEB01", SecurityDescriptor: sd(t, sidAlice, full)},
			SID: sidWeb, SAMAccountName: "WEB01$"},
		Account: model.Account{PrimaryGroupID: 515, Enabled: true},
	}}

	r := Build(snap, collectNow)
	edge := func(trustee, target string) []string {
		for _, e := range r.ControlEdges {
			if e.Trustee.Name == trustee && e.Target.Name == target {
				return e.Rights
			}
		}
		return nil
	}
	if got := edge("svc_pki", "corp.test"); !slices.Equal(got, []string{CtlDCSync}) {
		t.Errorf("DCSync : %v", got)
	}
	if got := edge("alice", "corp.test"); got != nil {
		t.Errorf("Get-Changes seul n'est pas DCSync : %v", got)
	}
	if got := edge("Helpdesk", "Administrator"); !slices.Equal(got, []string{CtlForceChangePassword}) {
		t.Errorf("ForceChangePassword : %v", got)
	}
	if got := edge("Domain Users", "IT Ops"); !slices.Equal(got, []string{CtlAddMember}) {
		t.Errorf("AddMember : %v", got)
	}
	if got := edge("Denied Ops", "IT Ops"); got != nil {
		t.Errorf("le refus doit l'emporter : %v", got)
	}
	if got := edge("IT Ops", "Domain Admins"); !slices.Equal(got, []string{CtlWriteDACL}) {
		t.Errorf("WriteDacl : %v", got)
	}
	if got := edge("alice", "WEB01$"); !slices.Equal(got, []string{CtlOwner, CtlWriteDACL}) {
		t.Errorf("propriétaire : %v", got)
	}
	for _, e := range r.ControlEdges {
		if e.Trustee.Privileged {
			t.Errorf("trustee Tier 0 conservé : %s -> %s", e.Trustee.Name, e.Target.Name)
		}
	}

	paths := map[string]ControlPath{}
	for _, p := range r.ControlPaths {
		paths[p.Name] = p
	}
	if p := paths["svc_pki"]; !p.Direct || !p.DCSync || p.Target != "corp.test" || p.TargetKind != KindDomain || !p.Privileged {
		t.Errorf("svc_pki : %+v", p)
	}
	if p := paths["Helpdesk"]; !p.Direct || p.Target != "Administrator" || p.DCSync || p.OpenToAll {
		t.Errorf("Helpdesk : %+v", p)
	}
	p := paths["Domain Users"]
	if p.Length != 2 || p.Direct || !p.OpenToAll || p.Target != "Domain Admins" ||
		!slices.Equal(p.Rights, []string{CtlAddMember, CtlWriteDACL}) ||
		!strings.Contains(p.Steps[0], "Domain Users : AddMember sur IT Ops") ||
		!strings.Contains(p.Steps[1], "IT Ops : WriteDacl sur Domain Admins") {
		t.Errorf("Domain Users : %+v", p)
	}
	if p := paths["alice"]; p.Length != 2 || p.Steps[0] != "alice est membre de Helpdesk" || p.Target != "Administrator" {
		t.Errorf("alice : %+v", p)
	}
	if _, ok := paths["IT Ops"]; !ok {
		t.Error("IT Ops contrôle directement Domain Admins")
	}
}

// Sans descripteurs de sécurité : aucune arête, aucun chemin, pas d'erreur.
func TestControlPathsWithoutSD(t *testing.T) {
	snap := testSnapshot(t)
	r := Build(snap, collectNow)
	if len(r.ControlEdges) != 0 || len(r.ControlPaths) != 0 || r.ControlPaths == nil {
		t.Errorf("arêtes %d, chemins %v", len(r.ControlEdges), r.ControlPaths)
	}
}

func TestControlMembershipStep(t *testing.T) {
	// Membre d'un groupe Tier 0 indirect : Ops contrôle Helpers (AddMember),
	// Helpers est membre de Backup Operators (Tier 0) -> chemin de 2 pas,
	// dont le second est une appartenance.
	snap := testSnapshot(t)
	sidOps, sidHelpers := dom.WithRID(3300), dom.WithRID(3301)
	sidBO := winsec.MustParseSIDString("S-1-5-32-551")
	snap.Groups = append(snap.Groups,
		group("Ops", sidOps),
		group("Helpers", sidHelpers),
		group("Backup Operators", sidBO, dn("Helpers")),
	)
	for i := range snap.Groups {
		if snap.Groups[i].SID.Equal(sidHelpers) {
			snap.Groups[i].SecurityDescriptor = sd(t, sidDA, allow(sidOps, winsec.RightGenericAll|winsec.DSGenericAll))
		}
	}
	r := Build(snap, collectNow)
	// Helpers est membre d'un groupe Tier 0 : il est lui-même Tier 0, le
	// chemin s'arrête donc dès qu'Ops le contrôle.
	for _, p := range r.ControlPaths {
		if p.Name == "Ops" {
			if !p.Direct || p.Target != "Helpers" || !slices.Equal(p.LastRights, []string{CtlGenericAll}) {
				t.Errorf("Ops : %+v", p)
			}
			return
		}
	}
	t.Error("chemin d'Ops absent")
}
