// internal/drift/drift_test.go
package drift_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/drift"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const base = "DC=corp,DC=test"

var (
	dom = winsec.MustParseSIDString("S-1-5-21-1-2-3")
	now = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
)

func dn(name string) string { return "CN=" + name + "," + base }

func user(name string, rid uint32) model.User {
	return model.User{
		Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: dom.WithRID(rid), SAMAccountName: name},
		Account:   model.Account{Enabled: true, PrimaryGroupID: 513},
	}
}

func computer(name string, rid uint32, primary uint32, uac uint32) model.Computer {
	return model.Computer{
		Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: dom.WithRID(rid), SAMAccountName: name + "$"},
		Account:   model.Account{Enabled: true, PrimaryGroupID: primary, UserAccountControl: uac},
	}
}

func inOU(c model.Computer, ou string) model.Computer {
	c.DN = "CN=" + c.Name + "," + ou
	return c
}

func group(name string, rid uint32, members ...string) model.Group {
	return model.Group{Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: dom.WithRID(rid), SAMAccountName: name},
		Members: members}
}

const (
	dcOU = "OU=Domain Controllers," + base
	gpo1 = "CN={1111},CN=Policies,CN=System," + base
	gpo2 = "CN={2222},CN=Policies,CN=System," + base
	full = winsec.DSGenericAll
	read = winsec.RightDSReadProperty
)

var allSources = []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPContainers, model.SourceLDAPADCS,
	model.SourceLDAPTrusts, model.SourceLDAPAuthN, model.SourceLDAPCertMap, model.SourceLDAPDMSA,
	model.SourceSMBSysvol, model.SourceSMBGPOContent, model.SourceRPCRegistry}

func allow(rid uint32, mask winsec.AccessMask, flags winsec.ACEFlags) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeAccessAllowed, Flags: flags, Mask: mask, SID: dom.WithRID(rid)}
}

// sd construit un descripteur dont le propriétaire est Domain Admins.
func sd(aces ...winsec.ACE) []byte {
	owner := dom.WithRID(512)
	b, err := (&winsec.SecurityDescriptor{Owner: &owner, Control: winsec.SEDACLPresent, DACL: &winsec.ACL{ACEs: aces}}).Marshal()
	if err != nil {
		panic(err)
	}
	return b
}

func snapshot() *model.Snapshot {
	return &model.Snapshot{
		Meta:      model.Meta{StartedAt: now, Sources: slices.Clone(allSources)},
		Domain:    model.Domain{Object: model.Object{DN: base, SecurityDescriptor: sd()}, DNSName: "corp.test", SID: dom},
		Users:     []model.User{user("adm", 1001), user("bob", 1002), user("svc", 1003)},
		Computers: []model.Computer{inOU(computer("DC01", 2001, 516, model.UACServerTrustAccount), dcOU), computer("WEB01", 2002, 515, 0)},
		Groups: []model.Group{group("Domain Admins", 512, dn("adm")), group("Domain Users", 513),
			group("Domain Controllers", 516), group("Helpdesk", 1100, dn("bob"))},
		Containers: &model.Containers{
			Items: []model.Container{
				{Object: model.Object{DN: base}},
				{Object: model.Object{DN: dcOU, SecurityDescriptor: sd()}, GPLink: "[LDAP://" + gpo1 + ";0]"},
			},
			GPOs: []model.GPO{
				{Object: model.Object{DN: gpo1, Name: "{1111}", SecurityDescriptor: sd()}, DisplayName: "DC", Version: 3,
					Sysvol:  &model.SysvolACL{SecurityDescriptor: sd()},
					Content: &model.GPOContent{UserRights: []model.UserRight{{Right: "SeDebugPrivilege", Trustees: []string{"*" + dom.WithRID(512).String()}}}}},
				{Object: model.Object{DN: gpo2, Name: "{2222}", SecurityDescriptor: sd()}, DisplayName: "Autre"},
			},
			AdminSDHolder: &model.Object{DN: "CN=AdminSDHolder,CN=System," + base, SecurityDescriptor: sd()},
		},
		ADCS: &model.ADCS{Installed: true,
			Templates: []model.CertTemplate{{Object: model.Object{DN: dn("User"), Name: "User", SecurityDescriptor: sd()}}},
			EnrollmentServices: []model.EnrollmentService{{Object: model.Object{DN: dn("CA1"), Name: "CA1", SecurityDescriptor: sd()},
				CAName: "CA1", Templates: []string{"User"}, Registry: &model.CARegistry{Security: sd(), Extended: true, AuditFilter: 127}}},
		},
	}
}

func compare(t *testing.T, ref, cur *model.Snapshot) *drift.Report {
	t.Helper()
	r, err := drift.Compare(ref, cur, drift.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(r *drift.Report, category, kind, object, field string) *drift.Change {
	for i, c := range r.Changes {
		if c.Category == category && c.Kind == kind && c.Object == object && strings.Contains(c.Field, field) {
			return &r.Changes[i]
		}
	}
	return nil
}

func expect(t *testing.T, r *drift.Report, category, kind, object, field string, risk bool) {
	t.Helper()
	c := find(r, category, kind, object, field)
	switch {
	case c == nil:
		t.Errorf("changement absent : %s %s %s %q dans %+v", category, kind, object, field, r.Changes)
	case c.Risk != risk:
		t.Errorf("%s %s : risque = %v, attendu %v", object, field, c.Risk, risk)
	}
}

func TestNoChange(t *testing.T) {
	r := compare(t, snapshot(), snapshot())
	if len(r.Changes) != 0 || len(r.NotComparable) != 0 {
		t.Fatalf("changements %+v, non comparables %+v", r.Changes, r.NotComparable)
	}
}

func TestMembershipAndTier0(t *testing.T) {
	cur := snapshot()
	cur.Groups[0].Members = []string{dn("bob")} // adm sort, bob entre
	r := compare(t, snapshot(), cur)
	expect(t, r, drift.CategoryMembership, drift.KindAdded, "bob", "Domain Admins", true)
	expect(t, r, drift.CategoryMembership, drift.KindRemoved, "adm", "Domain Admins", false)
	expect(t, r, drift.CategoryTier0, drift.KindAdded, "bob", "promu", true)
	expect(t, r, drift.CategoryTier0, drift.KindRemoved, "adm", "toujours présent", false)
}

func TestNewAccountInNestedGroup(t *testing.T) {
	ref, cur := snapshot(), snapshot()
	for _, s := range []*model.Snapshot{ref, cur} {
		s.Groups[0].Members = []string{dn("adm"), dn("Helpdesk")}
	}
	cur.Users = append(cur.Users, user("intrus", 1004))
	cur.Groups[3].Members = append(cur.Groups[3].Members, dn("intrus"))
	r := compare(t, ref, cur)
	expect(t, r, drift.CategoryMembership, drift.KindAdded, "intrus", "Helpdesk", true)
	expect(t, r, drift.CategoryTier0, drift.KindAdded, "intrus", "nouveau", true)
}

func TestPrimaryGroupAndNewController(t *testing.T) {
	cur := snapshot()
	cur.Users[1].PrimaryGroupID = 512
	cur.Computers = append(cur.Computers, computer("DC02", 2003, 516, model.UACServerTrustAccount))
	r := compare(t, snapshot(), cur)
	expect(t, r, drift.CategoryMembership, drift.KindAdded, "bob", "Domain Admins", true)
	expect(t, r, drift.CategoryController, drift.KindAdded, "DC02$", "nouveau", true)
}

func TestTier0Attributes(t *testing.T) {
	ref, cur := snapshot(), snapshot()
	then, later := now.Add(-48*time.Hour), now.Add(-time.Hour)
	ref.Users[0].PwdLastSet, cur.Users[0].PwdLastSet = &then, &later
	a := &cur.Users[0]
	a.ServicePrincipalNames = []string{"HTTP/web"}
	a.UserAccountControl = model.UACDontReqPreauth
	a.KeyCredentialLinks = 1
	a.SIDHistory = []winsec.SID{dom.WithRID(519)}
	// Le mot de passe d'un DC change seul : jamais signalé.
	ref.Computers[0].PwdLastSet, cur.Computers[0].PwdLastSet = &then, &later
	r := compare(t, ref, cur)
	for _, field := range []string{"préauthentification", "clés msDS", "mot de passe changé"} {
		expect(t, r, drift.CategoryAccount, drift.KindModified, "adm", field, true)
	}
	expect(t, r, drift.CategoryAccount, drift.KindAdded, "adm", "SPN", true)
	expect(t, r, drift.CategoryAccount, drift.KindAdded, "adm", "SIDHistory", true)
	if c := find(r, drift.CategoryAccount, drift.KindModified, "DC01$", "mot de passe"); c != nil {
		t.Errorf("mot de passe de DC signalé : %+v", c)
	}
}

func TestDelegationOutsideTier0(t *testing.T) {
	cur := snapshot()
	cur.Computers[1].UserAccountControl = model.UACTrustedForDelegation
	cur.Users[2].AllowedToDelegateTo = []string{"cifs/DC01"}
	r := compare(t, snapshot(), cur)
	expect(t, r, drift.CategoryDelegation, drift.KindAdded, "WEB01$", "non contrainte", true)
	expect(t, r, drift.CategoryDelegation, drift.KindAdded, "svc", "vers un DC", true)
}

func TestMissingDataIsNotUnchanged(t *testing.T) {
	cur := snapshot()
	cur.Groups = nil
	cur.Meta.Errors = []model.CollectionError{{Collection: "groups", Message: "délai dépassé"}}
	r := compare(t, snapshot(), cur)
	if len(r.Changes) != 0 || len(r.NotComparable) != 1 || !strings.Contains(r.NotComparable[0].Reason, "groups") {
		t.Fatalf("changements %+v, non comparables %+v", r.Changes, r.NotComparable)
	}
	var b bytes.Buffer
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Aucun changement du Tier 0") || !strings.Contains(b.String(), "ce qui a pu être comparé") {
		t.Errorf("texte trompeur :\n%s", b.String())
	}
}

func TestDomainMismatchAndOrder(t *testing.T) {
	other := snapshot()
	other.Domain.SID = winsec.MustParseSIDString("S-1-5-21-9-9-9")
	if _, err := drift.Compare(snapshot(), other, drift.Options{}); !errors.Is(err, drift.ErrDomainMismatch) {
		t.Fatalf("erreur : %v", err)
	}
	old := snapshot()
	old.Meta.StartedAt = now.Add(-time.Hour)
	if r := compare(t, snapshot(), old); len(r.Warnings) != 1 {
		t.Errorf("avertissements : %v", r.Warnings)
	}
}

func TestTextNeutralisesControlCharacters(t *testing.T) {
	cur := snapshot()
	cur.Users = append(cur.Users, user("x\x1b[2J\u202e", 1005))
	cur.Groups[0].Members = append(cur.Groups[0].Members, dn("x\x1b[2J\u202e"))
	var b bytes.Buffer
	if err := compare(t, snapshot(), cur).WriteText(&b); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(b.String(), "\x1b\u202e") {
		t.Errorf("caractères non neutralisés : %q", b.String())
	}
}

func TestRightsAndOwner(t *testing.T) {
	cur := snapshot()
	// Contrôle total ajouté sur AdminSDHolder, lecture ajoutée sur le domaine,
	// ACE héritée ignorée, propriétaire et ACE changés sur un compte hors périmètre.
	cur.Containers.AdminSDHolder.SecurityDescriptor = sd(allow(1100, full, 0))
	cur.Domain.SecurityDescriptor = sd(allow(1100, read, 0))
	cur.Containers.Items[1].SecurityDescriptor = sd(allow(1100, full, winsec.ACEFlagInherited))
	cur.Users[2].SecurityDescriptor = sd(allow(1100, full, 0))
	ref := snapshot()
	ref.Users[2].SecurityDescriptor = sd()
	r := compare(t, ref, cur)
	expect(t, r, drift.CategoryRights, drift.KindAdded, "AdminSDHolder", "Helpdesk", true)
	expect(t, r, drift.CategoryRights, drift.KindAdded, "domaine corp.test", "Helpdesk", false)
	if len(r.Changes) != 2 {
		t.Errorf("changements en trop : %+v", r.Changes)
	}

	cur = snapshot()
	owner := dom.WithRID(1002)
	cur.Containers.Items[1].SecurityDescriptor, _ = (&winsec.SecurityDescriptor{Owner: &owner,
		Control: winsec.SEDACLPresent, DACL: &winsec.ACL{}}).Marshal()
	expect(t, compare(t, snapshot(), cur), drift.CategoryRights, drift.KindModified, dcOU, "propriétaire", true)
}

func TestUnreadableDescriptorIsNotUnchanged(t *testing.T) {
	cur := snapshot()
	cur.Domain.SecurityDescriptor = []byte{1, 2, 3}
	cur.Containers.AdminSDHolder.SecurityDescriptor = nil
	r := compare(t, snapshot(), cur)
	if len(r.NotComparable) != 2 {
		t.Fatalf("non comparables : %+v", r.NotComparable)
	}
}

func TestGPO(t *testing.T) {
	cur := snapshot()
	cur.Containers.Items[1].GPLink += "[LDAP://" + gpo2 + ";0]"
	g := &cur.Containers.GPOs[0]
	g.Version = 4
	g.Content.UserRights[0].Trustees = append(g.Content.UserRights[0].Trustees, "*"+dom.WithRID(1100).String())
	g.Sysvol.SecurityDescriptor = sd(allow(1100, 0x2, 0))
	r := compare(t, snapshot(), cur)
	expect(t, r, drift.CategoryGPO, drift.KindAdded, dcOU, "Autre", true)
	expect(t, r, drift.CategoryGPO, drift.KindAdded, "GPO « DC »", "droit d'utilisateur", true)
	expect(t, r, drift.CategoryGPO, drift.KindAdded, "GPO « DC » (SYSVOL)", "Helpdesk", true)
	if c := find(r, drift.CategoryGPO, drift.KindModified, "GPO « DC »", "version"); c != nil {
		t.Errorf("version répétée alors que le contenu est détaillé : %+v", c)
	}

	// Version seule : contenu modifié sans détail.
	cur = snapshot()
	cur.Containers.GPOs[0].Version = 4
	expect(t, compare(t, snapshot(), cur), drift.CategoryGPO, drift.KindModified, "GPO « DC »", "version", true)

	// Lecture partielle : non comparable.
	cur = snapshot()
	cur.Containers.GPOs[0].Content.Error = "accès refusé"
	if r := compare(t, snapshot(), cur); len(r.NotComparable) != 1 {
		t.Errorf("non comparables : %+v", r.NotComparable)
	}
}

func TestADCSAndTrusts(t *testing.T) {
	cur := snapshot()
	cur.ADCS.Templates[0].CertificateNameFlag = model.CertNameEnrolleeSuppliesSubject
	ca := &cur.ADCS.EnrollmentServices[0]
	ca.Templates = append(ca.Templates, "ESC1")
	ca.Registry.EditFlags = model.EditfAttributeSubjectAltName2
	ca.Registry.Security = sd(allow(1100, winsec.AccessMask(model.CAManageCA), 0))
	cur.Trusts = []model.Trust{{Partner: "autre.test", Direction: model.TrustDirectionOutbound}}
	r := compare(t, snapshot(), cur)
	expect(t, r, drift.CategoryADCS, drift.KindModified, "modèle User", "Name-Flag", true)
	expect(t, r, drift.CategoryADCS, drift.KindAdded, "autorité CA1", "modèle publié", true)
	expect(t, r, drift.CategoryADCS, drift.KindModified, "autorité CA1", "EditFlags", true)
	expect(t, r, drift.CategoryADCS, drift.KindAdded, "autorité CA1 (droits de l'autorité)", "Helpdesk", true)
	expect(t, r, drift.CategoryTrust, drift.KindAdded, "autre.test", "", true)

	cur = snapshot()
	cur.ADCS.EnrollmentServices[0].Registry = &model.CARegistry{Error: "injoignable"}
	r = compare(t, snapshot(), cur)
	if len(r.Changes) != 0 || len(r.NotComparable) != 1 {
		t.Errorf("registre illisible : changements %+v, non comparables %+v", r.Changes, r.NotComparable)
	}
}
