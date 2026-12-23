// internal/enrich/pso_test.go

package enrich

import (
	"slices"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func psoFixture(name string, prec, minLen int, guid byte, appliesTo ...string) model.PasswordSettings {
	return model.PasswordSettings{
		Object:   model.Object{DN: "CN=" + name + ",CN=Password Settings Container,CN=System,DC=corp,DC=test", Name: name, GUID: winsec.GUID{guid}},
		Readable: true, Precedence: prec, MinLength: minLen, Complexity: true, LockoutThreshold: 5, AppliesTo: appliesTo,
	}
}

func psoSnapshot(t *testing.T) *model.Snapshot {
	snap := testSnapshot(t)
	snap.Domain.PasswordPolicy = model.PasswordPolicy{MinLength: 12, Properties: model.PwdPropComplex, LockoutThreshold: 5}
	for i := range snap.Groups {
		g := &snap.Groups[i]
		g.Security = true
		switch g.SAMAccountName {
		case "Domain Users", "Domain Admins", "All Staff", "Loop A":
			g.Scope = "global"
		case "Loop B":
			g.Scope = "universal"
		default:
			g.Scope = "builtin_local"
		}
	}
	unreadable := model.PasswordSettings{Object: model.Object{Name: "Unreadable"}, AppliesTo: []string{dn("Domain Users")}}
	snap.PasswordSettings = []model.PasswordSettings{
		psoFixture("Staff", 20, 8, 1, dn("All Staff")),       // via Domain Users imbriqué dans All Staff
		psoFixture("StaffTie", 20, 6, 2, dn("All Staff")),    // même priorité, GUID plus grand : perd
		psoFixture("Admins", 10, 16, 3, dn("Domain Admins")), // priorité plus forte
		psoFixture("Direct", 50, 14, 4, dn("svc_pki")),       // liée au compte : l'emporte sur les groupes
		psoFixture("Universal", 1, 4, 5, dn("Loop B")),       // groupe universel : ignorée par Windows
		unreadable,
	}
	return snap
}

func TestResultantPSO(t *testing.T) {
	r := Build(psoSnapshot(t), collectNow)
	acc := map[string]Account{}
	for _, a := range r.Accounts {
		acc[a.SAMAccountName] = a
	}
	want := map[string]struct {
		pso    string
		length int
		weaker bool
	}{
		"alice":         {"Staff", 8, true},
		"Administrator": {"Admins", 16, false},
		"svc_pki":       {"Direct", 14, false},
	}
	for name, w := range want {
		a := acc[name]
		if a.PSO != w.pso || a.EffectiveMinPasswordLength != w.length || a.WeakerPasswordPolicy != w.weaker || !a.EffectiveComplexity {
			t.Errorf("%s : PSO %q, longueur %d, plus faible %v ; attendu %+v", name, a.PSO, a.EffectiveMinPasswordLength, a.WeakerPasswordPolicy, w)
		}
	}

	pol := map[string]PasswordPolicy{}
	for _, p := range r.PasswordPolicies {
		pol[p.Name] = p
	}
	if len(r.PasswordPolicies) != 6 || r.PasswordPolicies[0].Name != "Unreadable" {
		t.Fatalf("PSO : %+v", r.PasswordPolicies)
	}
	if s := pol["Staff"]; !slices.Equal(s.Accounts, []string{"alice"}) || len(s.PrivilegedAccounts) != 0 || !s.WeakerThanDomain ||
		!slices.Equal(s.AppliesTo, []string{"All Staff"}) {
		t.Errorf("Staff : %+v", s)
	}
	if a := pol["Admins"]; !slices.Equal(a.Accounts, []string{"Administrator"}) || !slices.Equal(a.PrivilegedAccounts, []string{"Administrator"}) || a.WeakerThanDomain {
		t.Errorf("Admins : %+v", a)
	}
	for _, n := range []string{"StaffTie", "Universal", "Unreadable"} {
		if len(pol[n].Accounts) != 0 {
			t.Errorf("%s ne devrait s'appliquer à aucun compte : %v", n, pol[n].Accounts)
		}
	}
	if u := pol["Unreadable"]; u.Readable || u.WeakerThanDomain {
		t.Errorf("Unreadable : %+v", u)
	}
}

func TestResultantPSOPrivilegedWeaker(t *testing.T) {
	snap := psoSnapshot(t)
	// Sans la PSO des administrateurs, Administrator hérite de la PSO Staff.
	snap.PasswordSettings = slices.DeleteFunc(snap.PasswordSettings, func(p model.PasswordSettings) bool { return p.Name == "Admins" })
	r := Build(snap, collectNow)
	for _, a := range r.Accounts {
		if a.SAMAccountName == "Administrator" && (a.PSO != "Staff" || !a.WeakerPasswordPolicy || !a.Privileged) {
			t.Errorf("Administrator : %+v", a)
		}
	}
	for _, p := range r.PasswordPolicies {
		if p.Name == "Staff" && !slices.Equal(p.PrivilegedAccounts, []string{"Administrator"}) {
			t.Errorf("Staff : %+v", p)
		}
	}
}

func TestNoPSO(t *testing.T) {
	snap := testSnapshot(t)
	snap.Domain.PasswordPolicy = model.PasswordPolicy{MinLength: 12, Properties: model.PwdPropComplex | model.PwdPropStoreCleartext}
	r := Build(snap, collectNow)
	if r.PasswordPolicies == nil || len(r.PasswordPolicies) != 0 {
		t.Fatalf("PSO : %v", r.PasswordPolicies)
	}
	for _, a := range r.Accounts {
		if a.PSO != "" || a.EffectiveMinPasswordLength != 12 || !a.EffectiveComplexity || !a.EffectiveReversibleEncryption || a.WeakerPasswordPolicy {
			t.Errorf("%s : %+v", a.SAMAccountName, a)
		}
	}
}

func TestLAPSExpiredDays(t *testing.T) {
	past := collectNow.AddDate(0, 0, -45)
	future := collectNow.AddDate(0, 0, 10)
	for _, tc := range []struct {
		exp  *time.Time
		want int
	}{{nil, -1}, {&future, 0}, {&collectNow, 0}, {&past, 45}} {
		if got := lapsExpiredDays(tc.exp, collectNow); got != tc.want {
			t.Errorf("%v : %d, attendu %d", tc.exp, got, tc.want)
		}
	}
	snap := testSnapshot(t)
	snap.Computers = []model.Computer{{
		Principal: model.Principal{Object: model.Object{DN: "CN=PC1,DC=corp,DC=test"}, SID: dom.WithRID(4000), SAMAccountName: "PC1$"},
		Account:   model.Account{Enabled: true, PrimaryGroupID: 515}, LAPSKind: "windows", LAPSExpiration: &past,
	}}
	r := Build(snap, collectNow)
	if len(r.Computers) != 1 || r.Computers[0].LAPS != "windows" || r.Computers[0].LAPSExpiredDays != 45 {
		t.Errorf("ordinateur : %+v", r.Computers)
	}
}
