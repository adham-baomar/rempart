// internal/drift/drift_test.go
package drift_test

import (
	"bytes"
	"errors"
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

func group(name string, rid uint32, members ...string) model.Group {
	return model.Group{Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: dom.WithRID(rid), SAMAccountName: name},
		Members: members}
}

func snapshot() *model.Snapshot {
	return &model.Snapshot{
		Meta:      model.Meta{StartedAt: now, Sources: []string{model.SourceLDAP}},
		Domain:    model.Domain{Object: model.Object{DN: base}, DNSName: "corp.test", SID: dom},
		Users:     []model.User{user("adm", 1001), user("bob", 1002), user("svc", 1003)},
		Computers: []model.Computer{computer("DC01", 2001, 516, model.UACServerTrustAccount), computer("WEB01", 2002, 515, 0)},
		Groups: []model.Group{group("Domain Admins", 512, dn("adm")), group("Domain Users", 513),
			group("Domain Controllers", 516), group("Helpdesk", 1100, dn("bob"))},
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
	if len(r.Changes) != 0 || len(r.NotComparable) != 3 {
		// trois attributs facultatifs sans source : authn, certmap, dmsa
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
	if strings.Contains(b.String(), "Aucun changement des identités") || !strings.Contains(b.String(), "ce qui a pu être comparé") {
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
