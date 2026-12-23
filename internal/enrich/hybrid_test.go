// internal/enrich/hybrid_test.go
package enrich

import (
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

func hybridUser(name, desc string, rid uint32, spns ...string) model.User {
	return model.User{
		Principal: model.Principal{Object: model.Object{DN: "CN=" + name + ",CN=Users,DC=corp,DC=test"}, SID: dom.WithRID(rid), SAMAccountName: name, Description: desc},
		Account:   model.Account{UserAccountControl: 0x200, ServicePrincipalNames: spns},
	}
}

func hybridComputer(name string, rid uint32, ou string, uac uint32, pwd *time.Time) model.Computer {
	return model.Computer{
		Principal: model.Principal{Object: model.Object{DN: "CN=" + name + "," + ou}, SID: dom.WithRID(rid), SAMAccountName: name + "$"},
		Account:   model.Account{UserAccountControl: uac | 0x1000, Enabled: true, PwdLastSet: pwd},
	}
}

func TestHybridAssets(t *testing.T) {
	old := collectNow.AddDate(0, 0, -200)
	snap := &model.Snapshot{Domain: model.Domain{DNSName: "corp.test", SID: dom}}
	snap.Users = []model.User{
		hybridUser("MSOL_a1b2c3", "Account created by Microsoft Entra Connect with installation identifier x running on computer AADC01 configured to synchronize to tenant corp.onmicrosoft.com.", 1200),
		hybridUser("svc-adfs", "", 1201, "host/adfs.corp.test"),
		hybridUser("svc-sql", "", 1202, "MSSQLSvc/sql.corp.test"),
		hybridUser("alice", "", 1203),
	}
	snap.Computers = []model.Computer{
		hybridComputer("AZUREADSSOACC", 1300, "OU=Servers", 0, &old),
		hybridComputer("AADC01", 1301, "OU=Servers", 0, nil),
	}
	r := Build(snap, collectNow)
	got := map[string]HybridAsset{}
	for _, h := range r.HybridAssets {
		got[h.Name] = h
	}
	if len(got) != 3 {
		t.Fatalf("%d actif(s) : %+v", len(got), r.HybridAssets)
	}
	if s := got["MSOL_a1b2c3"]; s.Role != HybridSync || s.Host != "AADC01" || !s.HostFound || s.HostInTier0 || s.TierKnown {
		t.Errorf("synchronisation : %+v", s)
	}
	if s := got["AZUREADSSOACC$"]; s.Role != HybridSSO || s.PasswordAgeDays < 190 {
		t.Errorf("SSO : %+v", s)
	}
	if s := got["svc-adfs"]; s.Role != HybridADFS || s.SPN != "host/adfs.corp.test" {
		t.Errorf("AD FS : %+v", s)
	}
}

func TestHybridNoAssets(t *testing.T) {
	r := Build(&model.Snapshot{Domain: model.Domain{DNSName: "corp.test", SID: dom}}, collectNow)
	if r.HybridAssets == nil || len(r.HybridAssets) != 0 {
		t.Errorf("collection attendue vide et non nulle : %#v", r.HybridAssets)
	}
}
