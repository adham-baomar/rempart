// internal/enrich/sacl_test.go
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func sysAudit(sid winsec.SID, mask winsec.AccessMask, flags winsec.ACEFlags) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeSystemAudit, Flags: flags, Mask: mask, SID: sid}
}

func sysAuditObj(sid winsec.SID, mask winsec.AccessMask, flags winsec.ACEFlags, obj winsec.GUID) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeSystemAuditObject, Flags: flags, Mask: mask, SID: sid,
		ObjectFlags: winsec.ACEObjectTypePresent, ObjectType: obj}
}

func saclSD(t *testing.T, aces ...winsec.ACE) []byte {
	t.Helper()
	desc := &winsec.SecurityDescriptor{Control: winsec.SESACLPresent, SACL: &winsec.ACL{ACEs: aces}}
	b, err := desc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func saclSnapshot(objs ...model.SACLObject) *model.Snapshot {
	snap := &model.Snapshot{Domain: model.Domain{DNSName: "corp.test", SID: dom}}
	snap.SACL = &model.SACLAudit{Objects: objs}
	return snap
}

func TestSACLAudit(t *testing.T) {
	succ := winsec.ACEFlagSuccessfulAccess
	fail := winsec.ACEFlagFailedAccess
	allWP := winsec.RightWriteDACL | winsec.RightWriteOwner | winsec.RightDSWriteProperty
	objs := []model.SACLObject{
		// Racine complète : WriteDacl+WriteOwner+WP par Everyone (une ACE) et DCSync par Authenticated Users.
		{Role: model.SACLRoleDomainRoot, Name: "ok-root", Readable: true, SecurityDescriptor: saclSD(t,
			sysAudit(sidEveryone, allWP, succ),
			sysAuditObj(sidAuthenticated, winsec.RightDSControlAccess, succ, winsec.RightDSReplicationGetChangesAll))},
		// DCSync couvert par « tous les droits étendus » (ACE sans type d'objet).
		{Role: model.SACLRoleDomainRoot, Name: "ok-allext", Readable: true, SecurityDescriptor: saclSD(t,
			sysAudit(sidEveryone, allWP|winsec.RightDSControlAccess, succ))},
		// Racine : pas de DCSync, WriteOwner seulement en échec, WriteDacl limité aux enfants.
		{Role: model.SACLRoleDomainRoot, Name: "bad-root", Readable: true, SecurityDescriptor: saclSD(t,
			sysAudit(sidEveryone, winsec.RightWriteOwner, fail),
			sysAudit(sidEveryone, winsec.RightWriteDACL, succ|winsec.ACEFlagInheritOnly))},
		// Un principal étroit (Domain Admins) ne compte pas.
		{Role: model.SACLRoleAdminSDHold, Name: "narrow", Readable: true, SecurityDescriptor: saclSD(t,
			sysAudit(dom.WithRID(512), allWP, succ))},
		// Écriture de propriétés limitée à un attribut : insuffisante.
		{Role: model.SACLRoleDomainAdmins, Name: "one-attr", Readable: true, SecurityDescriptor: saclSD(t,
			sysAudit(sidEveryone, winsec.RightWriteDACL|winsec.RightWriteOwner, succ),
			sysAuditObj(sidEveryone, winsec.RightDSWriteProperty, succ, winsec.AttrMember))},
		// Générique GA par Domain Users : couvre tout.
		{Role: model.SACLRoleKrbtgt, Name: "generic", Readable: true, SecurityDescriptor: saclSD(t,
			sysAudit(dom.WithRID(513), winsec.RightGenericAll, succ))},
		// SACL vide (renvoyée) : tout manque.
		{Role: model.SACLRoleCA, Name: "empty-ca", Readable: true, SecurityDescriptor: saclSD(t)},
		// Illisible, ou descripteur corrompu : jamais en défaut.
		{Role: model.SACLRoleCA, Name: "unreadable", Error: "SeSecurityPrivilege"},
		{Role: model.SACLRoleCA, Name: "corrupt", Readable: true, SecurityDescriptor: []byte{1, 2, 3}},
	}
	d := NewDirectory(testSnapshot(t))
	got := map[string]SACLCheck{}
	for _, c := range enrichSACL(saclSnapshot(objs...), d) {
		got[c.Name] = c
	}
	if len(got) != len(objs) {
		t.Fatalf("%d résultats pour %d objets", len(got), len(objs))
	}
	for _, name := range []string{"ok-root", "ok-allext", "generic"} {
		if c := got[name]; !c.Readable || len(c.Missing) != 0 {
			t.Errorf("%s : %+v", name, c)
		}
	}
	if c := got["bad-root"]; !c.Readable || len(c.Missing) != 3 || c.Entries != 2 {
		t.Errorf("bad-root : %+v", c)
	}
	if c := got["narrow"]; len(c.Missing) != 3 {
		t.Errorf("narrow : %+v", c)
	}
	if c := got["one-attr"]; len(c.Missing) != 1 || !strings.Contains(c.Missing[0], "écriture de propriétés") {
		t.Errorf("one-attr : %+v", c)
	}
	if c := got["empty-ca"]; len(c.Missing) != 3 || c.Entries != 0 || !c.Readable {
		t.Errorf("empty-ca : %+v", c)
	}
	for _, name := range []string{"unreadable", "corrupt"} {
		if c := got[name]; c.Readable || len(c.Missing) != 0 {
			t.Errorf("%s : %+v", name, c)
		}
	}
	// Le DCSync n'est exigé que sur la racine du domaine.
	if slices.ContainsFunc(got["empty-ca"].Missing, func(s string) bool { return strings.Contains(s, "DCSync") }) {
		t.Error("DCSync exigé sur une autorité")
	}
}

func TestSACLUnavailable(t *testing.T) {
	if saclUnavailable(&model.Snapshot{}) != "" {
		t.Error("sans SACL : rien à signaler")
	}
	snap := saclSnapshot(model.SACLObject{Name: "a", Error: "x"})
	if why := saclUnavailable(snap); !strings.Contains(why, "SeSecurityPrivilege") {
		t.Errorf("%q", why)
	}
	snap.SACL.Objects = append(snap.SACL.Objects, model.SACLObject{Name: "b", Readable: true})
	if saclUnavailable(snap) != "" {
		t.Error("une SACL lisible suffit")
	}
	r := Build(saclSnapshot(model.SACLObject{Name: "a", Error: "x"}), collectNow)
	if r.Unavailable["sacl_audit"] == "" || len(r.SACLChecks) != 1 {
		t.Errorf("%v %v", r.Unavailable, r.SACLChecks)
	}
}
