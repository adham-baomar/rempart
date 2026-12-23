// internal/enrich/authn_test.go
//
// Silos et stratégies d'authentification ([MS-KILE] §3.3.5.4 et §3.3.5.5),
// durée de vie effective du TGT et stratégie Kerberos du domaine.
package enrich

import (
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestAuthNAndKerberosPolicy(t *testing.T) {
	snap := tier1Snapshot(t)
	snap.Domain.DN = base
	snap.Domain.DomainFunctionalLevel = 7
	const cfg = "CN=AuthN Policy Configuration,CN=Services,CN=Configuration," + base
	mk := func(name string, rid uint32) model.User {
		u := user(name, dom.WithRID(rid), 513, true)
		return u
	}
	silo, audit, direct, pu, none, notMember := mk("adm-silo", 4000), mk("adm-audit", 4001), mk("adm-direct", 4002), mk("adm-pu", 4003), mk("adm-none", 4004), mk("adm-notmember", 4005)
	silo.AssignedAuthNPolicySilo = "CN=Silo-T0," + cfg
	audit.AssignedAuthNPolicySilo = "cn=silo-audit," + strings.ToLower(cfg) // casse ignorée
	notMember.AssignedAuthNPolicySilo = "CN=Silo-T0," + cfg
	notMember.AssignedAuthNPolicy = "CN=Pol-Direct," + cfg // s'applique : hors silo
	direct.AssignedAuthNPolicy = "CN=Pol-Direct," + cfg
	snap.Users = append(snap.Users, silo, audit, direct, pu, none, notMember)
	snap.Groups = append(snap.Groups, group("Protected Users", dom.WithRID(ridProtectedUsers), pu.DN))
	snap.AuthN = &model.AuthNConfig{
		Policies: []model.AuthNPolicy{
			{Object: model.Object{DN: "CN=Pol-T0," + cfg, Name: "Pol-T0"}, Enforced: true, UserTGTLifetime: 120 * time.Minute, UserAllowedFrom: true},
			{Object: model.Object{DN: "CN=Pol-Direct," + cfg, Name: "Pol-Direct"}, Enforced: false, UserTGTLifetime: 60 * time.Minute},
		},
		Silos: []model.AuthNPolicySilo{
			{Object: model.Object{DN: "CN=Silo-T0," + cfg, Name: "Silo-T0"}, Enforced: true, Members: []string{strings.ToUpper(silo.DN)}, UserPolicy: "CN=Pol-T0," + cfg},
			{Object: model.Object{DN: "CN=Silo-Audit," + cfg, Name: "Silo-Audit"}, Enforced: false, Members: []string{audit.DN}, UserPolicy: "CN=Pol-T0," + cfg},
		},
	}
	// Stratégie Kerberos : GPO liée à la racine (MaxTicketAge 8 h) ; une GPO
	// liée à une UO ne compte pas.
	gRoot := "CN={55555555-0000-0000-0000-000000000001}," + policies
	gOU := "CN={55555555-0000-0000-0000-000000000002}," + policies
	eight, three, unlimited := 8, 3, 0
	for i := range snap.Containers.Items {
		switch {
		case strings.EqualFold(snap.Containers.Items[i].DN, base):
			snap.Containers.Items[i].GPLink += "[LDAP://" + gRoot + ";0]"
		case strings.EqualFold(snap.Containers.Items[i].DN, ouT1):
			snap.Containers.Items[i].GPLink += "[LDAP://" + gOU + ";0]"
		}
	}
	snap.Containers.GPOs = append(snap.Containers.GPOs,
		model.GPO{Object: model.Object{DN: gRoot, Name: "DDP"}, DisplayName: "Default Domain Policy",
			Content: &model.GPOContent{SecurityTemplate: true, KerberosPolicy: &model.KerberosPolicy{MaxTicketAge: &eight, MaxRenewAge: &three}}},
		model.GPO{Object: model.Object{DN: gOU, Name: "OU"}, DisplayName: "UO",
			Content: &model.GPOContent{SecurityTemplate: true, KerberosPolicy: &model.KerberosPolicy{MaxTicketAge: &unlimited}}},
	)
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceLDAPAuthN, model.SourceSMBGPOContent)

	r := Build(snap, collectNow)
	d := r.Domains[0]
	if d.MaxTicketAgeHours != 8 || d.MaxRenewAgeDays != 3 || d.MaxServiceAgeMinutes != 600 || d.KerberosPolicyOrigin != "GPO « Default Domain Policy »" {
		t.Errorf("stratégie Kerberos : %+v", d)
	}
	by := map[string]User{}
	for _, u := range r.Users {
		by[u.SAMAccountName] = u
	}
	check := func(name string, want UserAuthN) {
		t.Helper()
		got := by[name].UserAuthN
		if got.AuthnPolicySilo != want.AuthnPolicySilo || got.AuthnSiloMember != want.AuthnSiloMember || got.AuthnSiloEnforced != want.AuthnSiloEnforced ||
			got.AuthnPolicy != want.AuthnPolicy || got.AuthnPolicyEnforced != want.AuthnPolicyEnforced || got.AuthnPolicyRestrictsFrom != want.AuthnPolicyRestrictsFrom ||
			got.TGTLifetimeMinutes != want.TGTLifetimeMinutes || !strings.Contains(got.TGTLifetimeOrigin, want.TGTLifetimeOrigin) {
			t.Errorf("%s : %+v, attendu %+v", name, got, want)
		}
	}
	domainOrigin := "stratégie Kerberos du domaine (GPO « Default Domain Policy »)"
	check("adm-silo", UserAuthN{"Silo-T0", true, true, "Pol-T0", true, true, 120, "stratégie « Pol-T0 »"})
	check("adm-audit", UserAuthN{"Silo-Audit", true, false, "Pol-T0", true, true, 120, "stratégie « Pol-T0 »"})
	// Stratégie directe en audit : sa durée de vie ne s'applique pas.
	check("adm-direct", UserAuthN{"", false, false, "Pol-Direct", false, false, 480, domainOrigin})
	check("adm-notmember", UserAuthN{"Silo-T0", false, false, "Pol-Direct", false, false, 480, domainOrigin})
	check("adm-pu", UserAuthN{"", false, false, "", false, false, 240, "Protected Users"})
	check("adm-none", UserAuthN{"", false, false, "", false, false, 480, domainOrigin})

	// Sans la source ldap_authn : champs vides ; sans contenu des GPO : défaut.
	snap.Meta.Sources = []string{model.SourceLDAP}
	r = Build(snap, collectNow)
	for _, u := range r.Users {
		if u.AuthnPolicy != "" || u.TGTLifetimeMinutes != 0 {
			t.Errorf("%s : %+v sans ldap_authn", u.SAMAccountName, u.UserAuthN)
		}
	}
	if d := r.Domains[0]; d.MaxTicketAgeHours != 10 || !strings.Contains(d.KerberosPolicyOrigin, "non lu") {
		t.Errorf("défaut : %+v", d)
	}
}

func TestLongerLifetime(t *testing.T) {
	for _, c := range []struct {
		a, b int
		want bool
	}{{0, 10, true}, {10, 0, false}, {12, 10, true}, {8, 10, false}, {0, 0, false}} {
		if got := longerLifetime(c.a, c.b); got != c.want {
			t.Errorf("longerLifetime(%d, %d) = %v", c.a, c.b, got)
		}
	}
}
