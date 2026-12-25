// internal/enrich/infra_test.go
package enrich

import (
	"slices"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestDCSubnetsAndBackup(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	last := now.AddDate(0, 0, -45)
	snap := &model.Snapshot{Domain: model.Domain{DNSName: "corp.test"}, Infra: &model.Infra{
		Subnets: []string{"10.0.30.0/24", "illisible"},
		DCAddresses: []model.DCAddress{
			{Name: "DC01$", Addresses: []string{"10.0.30.10", "fe80::1"}},
			{Name: "DC02$", Addresses: []string{"10.0.99.10"}},
			{Name: "DC03$", Addresses: []string{"fd00::3"}},
		},
		Backup: &model.BackupState{LastBackup: &last},
	}}
	got := enrichDCSubnets(snap)
	if len(got) != 2 || !got[0].Covered || got[1].Covered || got[1].Uncovered != "10.0.99.10" {
		t.Errorf("sous-réseaux : %+v", got)
	}
	if b := enrichADBackup(snap, now); len(b) != 1 || b[0].AgeDays != 45 {
		t.Errorf("sauvegarde : %+v", b)
	}
	snap.Infra.Backup.LastBackup = nil
	if b := enrichADBackup(snap, now); b[0].AgeDays != -1 {
		t.Errorf("sans sauvegarde : %+v", b)
	}
}

func TestRODCPolicy(t *testing.T) {
	dom := winsec.MustParseSIDString("S-1-5-21-1-2-3")
	pr := func(rid uint32, name, dn string) model.Principal {
		return model.Principal{Object: model.Object{DN: dn}, SID: dom.WithRID(rid), SAMAccountName: name}
	}
	snap := &model.Snapshot{
		Domain: model.Domain{SID: dom},
		Users: []model.User{
			{Principal: pr(1100, "adm-t0", "CN=adm-t0,DC=c"), Account: model.Account{Enabled: true, PrimaryGroupID: 513}},
			{Principal: pr(1101, "alice", "CN=alice,DC=c"), Account: model.Account{Enabled: true, PrimaryGroupID: 513}},
		},
		Groups: []model.Group{
			{Principal: pr(512, "Domain Admins", "CN=Domain Admins,DC=c"), Members: []string{"CN=adm-t0,DC=c"}},
			{Principal: pr(513, "Domain Users", "CN=Domain Users,DC=c")},
			{Principal: pr(571, "Allowed", "CN=Allowed,DC=c"), Members: []string{"CN=alice,DC=c", "CN=adm-t0,DC=c"}},
			{Principal: pr(572, "Denied RODC Password Replication Group", "CN=Denied,DC=c"), Members: []string{"CN=Domain Admins,DC=c"}},
		},
		Infra: &model.Infra{RODCs: []model.RODC{
			{Name: "RODC1$", Reveal: []string{"CN=Allowed,DC=c"}, Never: []string{"CN=Denied,DC=c",
				"CN=Administrators,CN=Builtin,DC=c", "CN=Account Operators,CN=Builtin,DC=c",
				"CN=Server Operators,CN=Builtin,DC=c", "CN=Backup Operators,CN=Builtin,DC=c"}},
			{Name: "RODC2$", Reveal: []string{"CN=Allowed,DC=c", "CN=Domain Users,DC=c"}, Never: []string{}},
		}},
	}
	got := enrichRODCs(snap, newDirectory(snap, nil))
	if a := got[0]; len(a.PrivilegedAllowed)+len(a.OpenAllowed)+len(a.MissingDenied) != 0 {
		t.Errorf("RODC1 doit être conforme : %+v", a)
	}
	b := got[1]
	if !slices.Equal(b.PrivilegedAllowed, []string{"adm-t0"}) || !slices.Equal(b.OpenAllowed, []string{"Domain Users"}) || len(b.MissingDenied) != 5 {
		t.Errorf("RODC2 : %+v", b)
	}
}
