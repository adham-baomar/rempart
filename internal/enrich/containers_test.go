// internal/enrich/containers_test.go
//
// Chemins de contrôle passant par la structure du domaine corp.test :
//
//	DC=corp,DC=test
//	├── OU=Corp            liens : « Blocked Policy » (normal), « Enforced Policy » (appliqué)
//	│   ├── OU=Tier0       blocage d'héritage ; lien « Tier0 Policy » ; Helpdesk : WriteDacl
//	│   │   └── t0admin    membre de Domain Admins, DACL héritée
//	│   └── OU=Admins      Ops : écriture de gPLink seule
//	│       └── t0b        membre de Domain Admins, DACL protégée (adminCount)
//	├── CN=Users           conteneur : alice y a GenericWrite (sans effet)
//	└── CN=AdminSDHolder,CN=System   Ops : WriteDacl
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const (
	base       = "DC=corp,DC=test"
	ouCorp     = "OU=Corp," + base
	ouTier0    = "OU=Tier0," + ouCorp
	ouAdmins   = "OU=Admins," + ouCorp
	policies   = "CN=Policies,CN=System," + base
	gpoTier0   = "CN={11111111-0000-0000-0000-000000000001}," + policies
	gpoBlocked = "CN={11111111-0000-0000-0000-000000000002}," + policies
	gpoEnforce = "CN={11111111-0000-0000-0000-000000000003}," + policies
)

func sdProtected(t *testing.T, owner winsec.SID, aces ...winsec.ACE) []byte {
	t.Helper()
	desc := &winsec.SecurityDescriptor{Control: winsec.SEDACLProtected, Owner: &owner, DACL: &winsec.ACL{ACEs: aces}}
	b, err := desc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func containerSnapshot(t *testing.T) *model.Snapshot {
	snap := testSnapshot(t)
	snap.Domain.DN = base
	sidHelp, sidOps, sidEd := dom.WithRID(3400), dom.WithRID(3401), dom.WithRID(3402)
	full := allow(sidDA, winsec.DSGenericAll)

	t0a := user("t0admin", dom.WithRID(3410), 513, true)
	t0a.DN = "CN=t0admin," + ouTier0
	t0a.SecurityDescriptor = sd(t, sidDA, full)
	t0b := user("t0b", dom.WithRID(3411), 513, true)
	t0b.DN = "CN=t0b," + ouAdmins
	t0b.SecurityDescriptor = sdProtected(t, sidDA, full)
	snap.Users = append(snap.Users, t0a, t0b)
	for i := range snap.Groups {
		if snap.Groups[i].SID.Equal(sidDA) {
			snap.Groups[i].Members = append(snap.Groups[i].Members, t0a.DN, t0b.DN)
		}
	}
	snap.Groups = append(snap.Groups, group("Helpdesk", sidHelp), group("Ops", sidOps), group("GPO Editors", sidEd))

	obj := func(dn, name string, desc []byte, classes ...string) model.Object {
		return model.Object{DN: dn, Name: name, ObjectClass: append([]string{"top"}, classes...), SecurityDescriptor: desc}
	}
	link := func(dn string, opt string) string { return "[LDAP://" + strings.ToLower(dn) + ";" + opt + "]" }
	holder := obj("CN=AdminSDHolder,CN=System,"+base, "AdminSDHolder",
		sdProtected(t, sidDA, full, allow(sidOps, winsec.RightWriteDACL)), "container")
	gpoSD := sd(t, sidDA, full, allow(sidEd, winsec.RightDSWriteProperty))

	snap.Containers = &model.Containers{
		Items: []model.Container{
			{Object: obj(base, "corp", sd(t, sidDA, full), "domainDNS")},
			{Object: obj(ouCorp, "Corp", sd(t, sidDA, full), "organizationalUnit"),
				GPLink: link(gpoBlocked, "0") + link(gpoEnforce, "2")},
			{Object: obj(ouTier0, "Tier0", sd(t, sidDA, full, allow(sidHelp, winsec.RightWriteDACL)), "organizationalUnit"),
				GPLink: link(gpoTier0, "0"), GPOptions: model.GPOptionsBlockInheritance},
			{Object: obj(ouAdmins, "Admins", sd(t, sidDA, full,
				allowObj(sidOps, winsec.RightDSWriteProperty, winsec.AttrGPLink)), "organizationalUnit")},
			{Object: obj("CN=Users,"+base, "Users", sd(t, sidDA, full,
				allow(sidAlice, winsec.RightDSWriteProperty)), "container")},
		},
		GPOs: []model.GPO{
			{Object: obj(gpoTier0, "{1}", gpoSD, "groupPolicyContainer"), DisplayName: "Tier0 Policy"},
			{Object: obj(gpoBlocked, "{2}", gpoSD, "groupPolicyContainer"), DisplayName: "Blocked Policy"},
			{Object: obj(gpoEnforce, "{3}", gpoSD, "groupPolicyContainer"), DisplayName: "Enforced Policy"},
		},
		AdminSDHolder: &holder,
	}
	return snap
}

func TestContainerControlPaths(t *testing.T) {
	snap := containerSnapshot(t)
	r := Build(snap, collectNow)

	has := func(trustee, target, kind string) bool {
		for _, e := range r.ControlEdges {
			if e.Trustee.Name == trustee && e.Target.Name == target && e.Kind == kind {
				return true
			}
		}
		return false
	}
	switch {
	case !has("OU=Tier0", "t0admin", EdgeInherit):
		t.Error("héritage OU=Tier0 -> t0admin absent")
	case has("OU=Admins", "t0b", EdgeInherit):
		t.Error("t0b a une DACL protégée : pas d'héritage")
	case !has("OU=Admins", "t0b", EdgeGPLink):
		t.Error("liaison de GPO sur OU=Admins -> t0b absente")
	case !has("Tier0 Policy", "t0admin", EdgeGPO):
		t.Error("GPO liée à OU=Tier0 -> t0admin absente")
	case has("Blocked Policy", "t0admin", EdgeGPO):
		t.Error("le blocage d'héritage doit arrêter « Blocked Policy »")
	case !has("Enforced Policy", "t0admin", EdgeGPO):
		t.Error("un lien appliqué ignore le blocage d'héritage")
	case has("alice", "CN=Users", EdgeRights):
		t.Error("GenericWrite sur un conteneur sans gPLink n'est pas un contrôle")
	}

	paths := map[string]ControlPath{}
	for _, p := range r.ControlPaths {
		paths[p.Name] = p
	}
	if p := paths["Helpdesk"]; !p.Direct || p.Target != "t0admin" || p.FirstTarget != "OU=Tier0" || p.FirstTargetDN != ouTier0 ||
		!slices.Equal(p.Steps, []string{"Helpdesk : WriteDacl sur OU=Tier0", "t0admin hérite des ACL de OU=Tier0"}) {
		t.Errorf("Helpdesk : %+v", p)
	}
	// Ops : AdminSDHolder (Tier 0 en soi) est plus proche que la liaison de GPO.
	if p := paths["Ops"]; !p.Direct || p.Target != "AdminSDHolder" || p.TargetKind != KindAdminSDHolder || p.Length != 1 {
		t.Errorf("Ops : %+v", p)
	}
	if p := paths["GPO Editors"]; !p.Direct || p.Length != 2 || p.TargetKind != KindUser || p.FirstTarget == "" ||
		!strings.Contains(p.Steps[1], "s'applique à t0admin") {
		t.Errorf("GPO Editors : %+v", p)
	}
	if _, ok := paths["alice"]; ok {
		t.Errorf("alice n'a aucun chemin : %+v", paths["alice"])
	}
	// Objets examinés : comptes, groupes, domaine et objets structurels avec un descripteur.
	want := 0
	for _, u := range snap.Users {
		if len(u.SecurityDescriptor) > 0 {
			want++
		}
	}
	for _, c := range snap.Computers {
		if len(c.SecurityDescriptor) > 0 {
			want++
		}
	}
	for _, g := range snap.Groups {
		if len(g.SecurityDescriptor) > 0 {
			want++
		}
	}
	want += len(snap.Containers.Items) - 1 + len(snap.Containers.GPOs) + 1 // la racine compte comme domaine
	if snap.Domain.SecurityDescriptor != nil {
		want++
	}
	if got := r.Examined["control_paths"]; got != want {
		t.Errorf("objets examinés : %d, %d attendus", got, want)
	}
}

func TestGPOLinkOnlyPath(t *testing.T) {
	// Sans AdminSDHolder, Ops n'atteint le Tier 0 que par la liaison de GPO.
	snap := containerSnapshot(t)
	snap.Containers.AdminSDHolder = nil
	r := Build(snap, collectNow)
	for _, p := range r.ControlPaths {
		if p.Name != "Ops" {
			continue
		}
		if !p.Direct || p.Target != "t0b" || !slices.Equal(p.Steps,
			[]string{"Ops : WriteGPLink sur OU=Admins", "une GPO liée à OU=Admins s'appliquerait à t0b"}) {
			t.Errorf("Ops : %+v", p)
		}
		return
	}
	t.Error("chemin d'Ops absent")
}

func TestParseGPLinkAndDN(t *testing.T) {
	links := model.ParseGPLink("[LDAP://cn={A},cn=policies,cn=system,DC=x;0][LDAP://cn={B},DC=x;3][bad][LDAP://cn={C},DC=x;z]")
	if len(links) != 2 || links[0].Disabled || links[0].Enforced || !links[1].Disabled || !links[1].Enforced ||
		links[1].DN != "cn={B},DC=x" {
		t.Errorf("gPLink : %+v", links)
	}
	if got := parentDN(`CN=Smith\, John,OU=A,DC=x`); got != "OU=A,DC=x" {
		t.Errorf("parentDN : %q", got)
	}
	if got := firstRDN(`CN=Smith\, John,OU=A,DC=x`); got != `CN=Smith\, John` {
		t.Errorf("firstRDN : %q", got)
	}
	if parentDN("DC=x") != "" {
		t.Error("racine sans parent")
	}
}

func TestSysvolControlPath(t *testing.T) {
	// « SYSVOL Writers » n'a aucun droit sur l'objet GPO, mais peut écrire dans
	// le dossier SYSVOL de « Tier0 Policy » (droit générique, à ramener aux
	// droits fichiers) ; CREATOR OWNER (héritage seul) et Authenticated Users
	// (lecture) sont sans effet ; jmp possède un script aux permissions propres.
	snap := containerSnapshot(t)
	sidW, sidJmp := dom.WithRID(3420), dom.WithRID(3421)
	snap.Groups = append(snap.Groups, group("SYSVOL Writers", sidW))
	snap.Users = append(snap.Users, user("jmp", sidJmp, 513, true))
	creatorOwner := winsec.ACE{Type: winsec.ACETypeAccessAllowed, Flags: winsec.ACEFlagInheritOnly | winsec.ACEFlagObjectInherit,
		Mask: winsec.RightGenericAll, SID: winsec.MustParseSIDString("S-1-3-0")}
	for i := range snap.Containers.GPOs {
		g := &snap.Containers.GPOs[i]
		g.SecurityDescriptor = sd(t, sidDA, allow(sidDA, winsec.DSGenericAll))
		if g.DisplayName == "Tier0 Policy" {
			g.Sysvol = &model.SysvolACL{
				Path: `\\dc01\SysVol\corp.test\Policies\{1}`,
				SecurityDescriptor: sd(t, sidDA, allow(sidDA, 0x1F01FF), creatorOwner,
					allow(winsec.MustParseSIDString("S-1-5-11"), 0x1200A9), allow(sidW, winsec.RightGenericWrite)),
				Entries: []model.SysvolEntry{{Path: "Machine/Scripts/Startup/run.ps1", SecurityDescriptor: sd(t, sidJmp, allow(sidDA, 0x1F01FF))}},
			}
		}
	}
	r := Build(snap, collectNow)
	paths := map[string]ControlPath{}
	for _, p := range r.ControlPaths {
		paths[p.Name] = p
	}
	if p := paths["SYSVOL Writers"]; !p.Direct || p.Target != "t0admin" ||
		p.Steps[0] != "SYSVOL Writers : SYSVOL:Write sur Tier0 Policy" {
		t.Errorf("SYSVOL Writers : %+v", p)
	}
	if p := paths["jmp"]; !p.Direct || !strings.Contains(p.Steps[0], "SYSVOL:Owner (Machine/Scripts/Startup/run.ps1)") {
		t.Errorf("jmp : %+v", p)
	}
	for _, n := range []string{"Authenticated Users", "CREATOR OWNER", "GPO Editors"} {
		if p, ok := paths[n]; ok {
			t.Errorf("%s ne doit pas avoir de chemin : %+v", n, p)
		}
	}
}

func TestAuthorityRegistry(t *testing.T) {
	snap := testSnapshot(t)
	sidOps := dom.WithRID(3500)
	snap.Groups = append(snap.Groups, group("PKI Ops", sidOps))
	au := winsec.MustParseSIDString("S-1-5-11")
	caACE := func(sid winsec.SID, m uint32) winsec.ACE { return allow(sid, winsec.AccessMask(m)) }
	snap.ADCS.EnrollmentServices[0].Registry = &model.CARegistry{
		ActivePolicy:         "CertificateAuthority_MicrosoftDefault.Policy",
		EditFlags:            model.EditfAttributeSubjectAltName2 | 0x11014e,
		DisableExtensionList: []string{model.OIDNTDSCASecurityExt},
		Security: sd(t, sidBA, caACE(sidBA, model.CAManageCA|model.CAManageCertificates),
			caACE(sidDA, model.CAManageCA|model.CAManageCertificates),
			caACE(sidOps, model.CAManageCertificates|model.CARead),
			caACE(au, model.CAEnroll|model.CARead)),
		EnrollmentAgentRights: []byte{1},
	}
	r := Build(snap, collectNow)
	a := r.Authorities[0]
	if !a.RegistryRead || !a.UserSpecifiedSAN || !a.AutoIssue || a.EnforceEncryptRequest || !a.SecurityExtensionDisabled || !a.AgentRestrictions {
		t.Errorf("drapeaux : %+v", a)
	}
	if !slices.Equal(a.LowPrivOfficers, []string{"PKI Ops"}) || len(a.LowPrivManagers) != 0 ||
		!slices.Equal(a.LowPrivEnrollers, []string{"Authenticated Users"}) {
		t.Errorf("droits : managers %v, officers %v, enrollers %v", a.LowPrivManagers, a.LowPrivOfficers, a.LowPrivEnrollers)
	}

	// Approbation requise, chiffrement exigé ; registre partiel : non lu.
	snap.ADCS.EnrollmentServices[0].Registry.RequestDisposition = model.RequestDispositionPending
	snap.ADCS.EnrollmentServices[0].Registry.InterfaceFlags = model.InterfaceFlagEnforceEncryptICertRequest
	if a := Build(snap, collectNow).Authorities[0]; a.AutoIssue || !a.EnforceEncryptRequest {
		t.Errorf("approbation / chiffrement : %+v", a)
	}
	snap.ADCS.EnrollmentServices[0].Registry.Error = "valeurs absentes : Security"
	if a := Build(snap, collectNow).Authorities[0]; a.RegistryRead || a.UserSpecifiedSAN || a.LowPrivOfficers == nil {
		t.Errorf("registre partiel : %+v", a)
	}
}
