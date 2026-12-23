// internal/enrich/enrich_test.go
//
// Domaine simulé corp.test : appartenance par member, par groupe principal et par
// principal étranger, imbrication cyclique, puis modèles de certificats couvrant
// ESC1 (direct, imbriqué, bloqué par un refus, non publié), ESC4 et les cas
// limites (All-Extended-Rights, DACL NULL, groupe restreint).
package enrich

import (
	"slices"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const domSID = "S-1-5-21-1004355036-1177252739-682049154"

var (
	dom        = winsec.MustParseSIDString(domSID)
	sidDU      = dom.WithRID(513)
	sidDA      = dom.WithRID(512)
	sidAlice   = dom.WithRID(1105)
	sidAdmin   = dom.WithRID(500)
	sidSvc     = dom.WithRID(1200)
	sidStaff   = dom.WithRID(3000)
	sidPKIOps  = dom.WithRID(3001)
	sidLoopA   = dom.WithRID(3100)
	sidLoopB   = dom.WithRID(3101)
	sidBA      = winsec.MustParseSIDString("S-1-5-32-544")
	sidUsers   = winsec.MustParseSIDString("S-1-5-32-545")
	sidPreW2K  = winsec.MustParseSIDString("S-1-5-32-554")
	fspAU      = "CN=S-1-5-11,CN=ForeignSecurityPrincipals,DC=corp,DC=test"
	collectNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
)

func dn(cn string) string { return "CN=" + cn + ",CN=Users,DC=corp,DC=test" }

func user(name string, sid winsec.SID, primary uint32, enabled bool) model.User {
	return model.User{
		Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: sid, SAMAccountName: name},
		Account:   model.Account{PrimaryGroupID: primary, Enabled: enabled},
	}
}

func group(name string, sid winsec.SID, members ...string) model.Group {
	return model.Group{
		Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: sid, SAMAccountName: name},
		Members:   members,
	}
}

func allow(sid winsec.SID, mask winsec.AccessMask) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeAccessAllowed, Mask: mask, SID: sid}
}

func allowObj(sid winsec.SID, mask winsec.AccessMask, obj winsec.GUID) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeAccessAllowedObject, Mask: mask, SID: sid,
		ObjectFlags: winsec.ACEObjectTypePresent, ObjectType: obj}
}

func sd(t *testing.T, owner winsec.SID, aces ...winsec.ACE) []byte {
	t.Helper()
	desc := &winsec.SecurityDescriptor{Owner: &owner, DACL: &winsec.ACL{ACEs: aces}}
	b, err := desc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func template(t *testing.T, name string, nameFlag uint32, desc []byte) model.CertTemplate {
	return model.CertTemplate{
		Object:              model.Object{DN: "CN=" + name + ",CN=Certificate Templates,CN=PKS", Name: name, SecurityDescriptor: desc},
		SchemaVersion:       2,
		CertificateNameFlag: nameFlag,
		ApplicationPolicies: []string{model.EKUClientAuth},
	}
}

func testSnapshot(t *testing.T) *model.Snapshot {
	enroll := func(sid winsec.SID) winsec.ACE {
		return allowObj(sid, winsec.RightDSControlAccess, winsec.RightCertificateEnrollment)
	}
	full := allow(sidDA, winsec.DSGenericAll)
	denyEveryone := winsec.ACE{Type: winsec.ACETypeAccessDeniedObject, Mask: winsec.RightDSControlAccess,
		SID: winsec.MustParseSIDString("S-1-1-0"), ObjectFlags: winsec.ACEObjectTypePresent,
		ObjectType: winsec.RightCertificateEnrollment}

	caCert := model.Certificate{Subject: "CN=CORP-CA", SHA1: "AA11", NotAfter: collectNow.Add(-time.Hour)}
	nullDACL, _ := (&winsec.SecurityDescriptor{Control: winsec.SEDACLPresent}).Marshal()

	return &model.Snapshot{
		Domain: model.Domain{DNSName: "corp.test", SID: dom},
		Users: []model.User{
			user("alice", sidAlice, 513, true),
			user("Administrator", sidAdmin, 513, true),
			user("svc_pki", sidSvc, 513, true),
		},
		Groups: []model.Group{
			group("Domain Users", sidDU),
			group("Domain Admins", sidDA, dn("Administrator")),
			group("Administrators", sidBA, dn("Domain Admins")),
			group("Users", sidUsers, dn("Domain Users"), fspAU),
			group("Pre-Windows 2000 Compatible Access", sidPreW2K, fspAU),
			group("All Staff", sidStaff, dn("Domain Users")),
			group("PKI Operators", sidPKIOps, dn("svc_pki")),
			group("Loop A", sidLoopA, dn("Loop B"), dn("alice")),
			group("Loop B", sidLoopB, dn("Loop A")),
		},
		ADCS: &model.ADCS{
			Installed: true,
			Templates: []model.CertTemplate{
				template(t, "ESC1Direct", model.CertNameEnrolleeSuppliesSubject, sd(t, sidDA, full, enroll(sidDU))),
				template(t, "ESC1Nested", model.CertNameEnrolleeSuppliesSubject, sd(t, sidDA, full, enroll(sidStaff))),
				template(t, "Denied", model.CertNameEnrolleeSuppliesSubject, sd(t, sidDA, denyEveryone, full, enroll(sidDU))),
				template(t, "Unpublished", model.CertNameEnrolleeSuppliesSubject, sd(t, sidDA, full, enroll(sidDU))),
				template(t, "ESC4", 0, sd(t, sidSvc, full,
					allow(winsec.MustParseSIDString("S-1-5-11"), winsec.RightDSWriteProperty|winsec.RightDSReadProperty))),
				template(t, "AllExtRights", 0, sd(t, sidDA, allow(winsec.MustParseSIDString("S-1-5-11"), winsec.RightDSControlAccess))),
				template(t, "Restricted", model.CertNameEnrolleeSuppliesSubject, sd(t, sidDA, full, enroll(sidPKIOps))),
				template(t, "NullDACL", 0, nullDACL),
				template(t, "NoACL", 0, nil),
				template(t, "Corrupt", 0, []byte{1, 2, 3}),
			},
			EnrollmentServices: []model.EnrollmentService{{
				Object: model.Object{DN: "CN=CORP-CA,CN=Enrollment Services,CN=PKS", Name: "CORP-CA",
					SecurityDescriptor: sd(t, sidBA, allow(sidBA, winsec.DSGenericAll))},
				CAName: "CORP-CA", DNSHostName: "ca01.corp.test",
				Templates:    []string{"esc1direct", "ESC1Nested", "Denied", "ESC4", "AllExtRights", "Restricted", "NullDACL"},
				Certificates: []model.Certificate{caCert},
			}},
			NTAuth: &model.CAObject{Certificates: []model.Certificate{caCert}},
		},
	}
}

func TestDirectoryMembership(t *testing.T) {
	d := NewDirectory(testSnapshot(t))
	alice := sidAlice.String()
	groups := d.GroupsOf(alice)
	for _, want := range []winsec.SID{sidDU, sidUsers, sidStaff, sidLoopA, sidLoopB} {
		if !slices.Contains(groups, want.String()) {
			t.Errorf("alice doit être membre de %s : %v", d.Lookup(want).Name, groups)
		}
	}
	if slices.Contains(groups, sidDA.String()) {
		t.Error("alice n'est pas administrateur")
	}

	tok := d.Token(sidAlice)
	if !tok["S-1-5-11"] || !tok["S-1-1-0"] || !tok[sidPreW2K.String()] {
		t.Errorf("jeton d'alice incomplet : %v", tok)
	}
	if tokE := d.Token(winsec.MustParseSIDString("S-1-1-0")); tokE["S-1-5-11"] {
		t.Error("Everyone ne porte pas Authenticated Users")
	}

	cases := []struct {
		sid        winsec.SID
		priv, open bool
	}{
		{sidAdmin, true, false},
		{sidDA, true, false},
		{sidBA, true, false},
		{sidAlice, false, false},
		{sidDU, false, true},
		{sidStaff, false, true}, // contient Domain Users
		{sidUsers, false, true},
		{sidPKIOps, false, false},
		{winsec.MustParseSIDString("S-1-5-11"), false, true},
		{dom.WithRID(519), true, false}, // Enterprise Admins non collecté
	}
	for _, c := range cases {
		p := d.Lookup(c.sid)
		if p.Privileged != c.priv || p.LowPrivileged != c.open {
			t.Errorf("%s : privilégié=%v ouvert=%v", p.Name, p.Privileged, p.LowPrivileged)
		}
	}
	if p := d.Lookup(winsec.MustParseSIDString("S-1-5-21-9-9-9-1000")); p.Kind != KindUnknown || p.Name == "" {
		t.Errorf("SID inconnu : %+v", p)
	}
}

func findTemplate(t *testing.T, r *Result, name string) Template {
	t.Helper()
	for _, tpl := range r.Templates {
		if tpl.Name == name {
			return tpl
		}
	}
	t.Fatalf("modèle %s absent", name)
	return Template{}
}

// esc1 rejoue la condition de RMP-PKI-001 en Go.
func esc1(t Template) bool {
	return t.Published && t.EnrolleeSuppliesSubject && !t.ManagerApproval && t.RASignature == 0 &&
		t.AllowsAuthentication && len(t.LowPrivEnrollers) > 0
}

func TestEnrichADCS(t *testing.T) {
	r := Build(testSnapshot(t), collectNow)
	if len(r.Templates) != 10 || len(r.Authorities) != 1 {
		t.Fatalf("%d modèles, %d autorités", len(r.Templates), len(r.Authorities))
	}
	if len(r.Warnings) != 1 {
		t.Errorf("un seul descripteur corrompu attendu : %v", r.Warnings)
	}

	direct := findTemplate(t, r, "ESC1Direct")
	if !esc1(direct) || !slices.Equal(direct.PublishedBy, []string{"CORP-CA"}) ||
		!slices.Equal(direct.LowPrivEnrollers, []string{"Domain Users"}) || direct.Owner == nil || direct.Owner.Name != "Domain Admins" {
		t.Errorf("ESC1Direct : %+v", direct)
	}
	if nested := findTemplate(t, r, "ESC1Nested"); !esc1(nested) || !slices.Equal(nested.LowPrivEnrollers, []string{"All Staff"}) {
		t.Errorf("ESC1Nested : %+v", nested)
	}
	if denied := findTemplate(t, r, "Denied"); esc1(denied) || len(denied.LowPrivEnrollers) != 0 {
		t.Errorf("le refus à Everyone doit bloquer l'inscription : %+v", denied.LowPrivEnrollers)
	}
	if un := findTemplate(t, r, "Unpublished"); un.Published || esc1(un) {
		t.Error("un modèle non publié n'est pas exploitable")
	}
	if rs := findTemplate(t, r, "Restricted"); esc1(rs) || len(rs.LowPrivEnrollers) != 0 {
		t.Error("PKI Operators n'est pas un groupe ouvert")
	}

	esc4 := findTemplate(t, r, "ESC4")
	if !slices.Equal(esc4.LowPrivWriters, []string{"Authenticated Users"}) || esc4.Owner == nil || esc4.Owner.Name != "svc_pki" {
		t.Errorf("ESC4 : écrivains %v, propriétaire %+v", esc4.LowPrivWriters, esc4.Owner)
	}
	for _, tr := range esc4.EnrollmentRights {
		if tr.Principal.Name == "svc_pki" && (!tr.WriteDACL || tr.WriteOwner || !tr.IsOwner) {
			t.Errorf("droits implicites du propriétaire : %+v", tr)
		}
	}

	if ext := findTemplate(t, r, "AllExtRights"); !slices.Equal(ext.LowPrivEnrollers, []string{"Authenticated Users"}) {
		t.Errorf("All-Extended-Rights vaut Enroll : %v", ext.LowPrivEnrollers)
	}
	if null := findTemplate(t, r, "NullDACL"); !slices.Equal(null.LowPrivWriters, []string{"Everyone"}) {
		t.Errorf("DACL NULL : %v", null.LowPrivWriters)
	}
	if noACL := findTemplate(t, r, "NoACL"); noACL.ACLRead || len(noACL.EnrollmentRights) != 0 {
		t.Error("sans descripteur, les droits sont inconnus")
	}
	if c := findTemplate(t, r, "Corrupt"); c.ACLRead {
		t.Error("un descripteur corrompu n'est pas considéré comme lu")
	}

	ca := r.Authorities[0]
	if !ca.InNTAuth || !ca.CertificateExpired || ca.Name != "CORP-CA" || len(ca.LowPrivWriters) != 0 || !ca.ACLRead {
		t.Errorf("autorité : %+v", ca)
	}
}

func TestBuildWithoutADCS(t *testing.T) {
	snap := testSnapshot(t)
	snap.ADCS = nil
	r := Build(snap, collectNow)
	if r.Templates != nil || r.Authorities != nil || r.Schema == nil {
		t.Errorf("sans AD CS : %+v", r)
	}
}

func TestEnrichAccounts(t *testing.T) {
	snap := testSnapshot(t)
	enc := uint32(0x18) // AES uniquement
	snap.Users[1].SupportedEncryptionTypes = &enc
	snap.Users[1].ServicePrincipalNames = []string{"HTTP/admin"}
	snap.Computers = []model.Computer{{
		Principal: model.Principal{Object: model.Object{DN: "CN=DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
		Account:   model.Account{UserAccountControl: model.UACServerTrustAccount, PrimaryGroupID: 516, Enabled: true},
	}}
	r := Build(snap, collectNow)
	byName := map[string]User{}
	for _, u := range r.Users {
		byName[u.SAMAccountName] = u
	}
	admin := byName["Administrator"]
	if !admin.Privileged || !slices.Equal(admin.PrivilegedVia, []string{"Administrators", "Domain Admins"}) ||
		admin.RC4Allowed || admin.RID != 500 || len(admin.ServicePrincipalNames) != 1 {
		t.Errorf("Administrator : %+v", admin)
	}
	if alice := byName["alice"]; alice.Privileged || !alice.RC4Allowed || !slices.Contains(alice.MemberOf, "All Staff") ||
		alice.PasswordAgeDays != -1 || len(alice.PrivilegedVia) != 0 {
		t.Errorf("alice : %+v", alice)
	}
	if dc := r.Computers[0]; !dc.DomainController || !dc.Privileged || !slices.Contains(dc.PrivilegedVia, "S-1-5-21-1004355036-1177252739-682049154-516") {
		t.Errorf("DC : %+v", dc)
	}
	for _, g := range r.Groups {
		if g.SAMAccountName == "Administrators" && (!g.Privileged || !slices.Contains(g.Members, "Administrator") || g.DirectMembers != 1) {
			t.Errorf("Administrators : %+v", g)
		}
		if g.SAMAccountName == "All Staff" && (!g.LowPrivileged || !slices.Contains(g.Members, "alice")) {
			t.Errorf("All Staff : %+v", g)
		}
	}
}
