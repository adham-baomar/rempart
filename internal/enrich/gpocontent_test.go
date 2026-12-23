// internal/enrich/gpocontent_test.go
//
// Collection gpp_passwords : rattachement au compte du domaine (avec ou sans
// préfixe), compte local, GPO liée ou non, partie désactivée, âge de
// l'élément et mot de passe changé depuis.
package enrich

import (
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichGPPPasswords(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	const g1 = "CN={G1},CN=Policies,CN=System,DC=corp,DC=local"
	const g2 = "CN={G2},CN=Policies,CN=System,DC=corp,DC=local"
	snap := &model.Snapshot{Containers: &model.Containers{
		Items: []model.Container{
			{Object: model.Object{DN: "OU=Postes,DC=corp,DC=local"}, GPLink: "[LDAP://cn={G1},cn=policies,cn=system,DC=corp,DC=local;0][LDAP://" + g2 + ";1]"},
		},
		GPOs: []model.GPO{
			{Object: model.Object{DN: g1, Name: "{G1}"}, DisplayName: "Postes", FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{G1}`,
				Flags: model.GPOFlagUserDisabled,
				Content: &model.GPOContent{Passwords: []model.GPPPassword{
					{File: "Machine/Preferences/Groups/Groups.xml", Part: "machine", Kind: "Groups", Element: "User", Item: "Administrator (built-in)",
						UserName: "Administrator (built-in)", Changed: "2026-12-05 12:00:00", Decryptable: true},
					{File: "Machine/Preferences/ScheduledTasks/ScheduledTasks.xml", Part: "machine", Kind: "ScheduledTasks", Element: "Task", Item: "Backup",
						UserName: `CORP\Adm-Jo`, Changed: "2026-11-15 00:00:00", Decryptable: true},
					{File: "User/Preferences/Drives/Drives.xml", Part: "user", Kind: "Drives", Element: "Drive", Item: "H:",
						UserName: "svc-old@corp.local", Changed: "bad", Decryptable: true},
				}}},
			{Object: model.Object{DN: g2, Name: "{G2}"}, Content: &model.GPOContent{Passwords: []model.GPPPassword{
				{File: "Machine/Preferences/Services/Services.xml", Part: "machine", Kind: "Services", Element: "NTService"},
			}}},
		},
	}}
	accounts := []Account{
		{SAMAccountName: "adm-jo", Enabled: true, Privileged: true, PrivilegedVia: []string{"Domain Admins"}, PasswordAgeDays: 5},
		{SAMAccountName: "svc-old", Enabled: false, PasswordAgeDays: 400},
	}
	got := enrichGPPPasswords(snap, accounts, now)
	if len(got) != 4 {
		t.Fatalf("%d objets, 4 attendus : %+v", len(got), got)
	}
	local, task, drive, svc := got[0], got[1], got[2], got[3]
	if local.Name != "Postes / Administrator (built-in)" || !local.LocalAccount || !local.Linked || !local.PartEnabled || local.ItemAgeDays != 9 ||
		local.Path != `\\corp.local\SysVol\corp.local\Policies\{G1}\Machine\Preferences\Groups\Groups.xml` || local.Status != "compte local, GPO appliquée" {
		t.Errorf("compte local : %+v", local)
	}
	if task.Account != "adm-jo" || !task.Privileged || task.LocalAccount || !task.PasswordChangedSince || task.ItemAgeDays != 30 ||
		!strings.HasPrefix(task.Status, "compte du domaine PRIVILÉGIÉ (Domain Admins), mot de passe du compte changé depuis") {
		t.Errorf("compte privilégié : %+v", task)
	}
	if drive.Account != "svc-old" || drive.AccountEnabled || drive.ItemAgeDays != -1 || drive.PasswordChangedSince || drive.PartEnabled ||
		drive.Status != "compte du domaine désactivé, partie user désactivée" {
		t.Errorf("lecteur : %+v", drive)
	}
	if svc.Linked || svc.Name != "{G2} / NTService" || !strings.HasSuffix(svc.Status, "GPO non liée") {
		t.Errorf("GPO non liée (lien désactivé) : %+v", svc)
	}
	if out := enrichGPPPasswords(&model.Snapshot{}, nil, now); out == nil || len(out) != 0 {
		t.Errorf("sans conteneurs : %+v", out)
	}
}

func TestEnrichScriptSecrets(t *testing.T) {
	const g1 = "CN={G1},CN=Policies,CN=System,DC=corp,DC=local"
	snap := &model.Snapshot{
		Containers: &model.Containers{
			Items: []model.Container{{Object: model.Object{DN: "OU=Postes,DC=corp,DC=local"}, GPLink: "[LDAP://" + g1 + ";0]"}},
			GPOs: []model.GPO{
				{Object: model.Object{DN: g1, Name: "{G1}"}, DisplayName: "Postes", FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{G1}`,
					Flags: model.GPOFlagUserDisabled,
					Content: &model.GPOContent{Scripts: 3, Secrets: []model.ScriptSecret{
						{File: "User/Scripts/Logon/map.cmd", Line: 4, Kind: "net-use", UserName: `CORP\adm-jo`, Excerpt: "net use …"},
						{File: "Machine/Scripts/Startup/s.ps1", Line: 1, Kind: "securestring", Excerpt: "…"},
					}}},
				{Object: model.Object{DN: "CN={G2}", Name: "{G2}"}}, // contenu non lu
			},
		},
		Netlogon: &model.ScriptShare{Path: `\\dc01\NETLOGON\`, Scripts: 2, Secrets: []model.ScriptSecret{
			{File: "tools/x.vbs", Line: 7, Kind: "mapnetworkdrive", UserName: "inconnu", Excerpt: "…"},
		}},
	}
	accounts := []Account{{SAMAccountName: "adm-jo", Enabled: true, Privileged: true, PrivilegedVia: []string{"Domain Admins"}}}
	got, scripts := enrichScriptSecrets(snap, accounts)
	if scripts != 5 || len(got) != 3 {
		t.Fatalf("%d scripts, %d relevés : %+v", scripts, len(got), got)
	}
	if a := got[0]; a.Name != "Postes : User/Scripts/Logon/map.cmd:4" || !a.Privileged || a.PartEnabled || !a.Linked ||
		a.Path != `\\corp.local\SysVol\corp.local\Policies\{G1}\User\Scripts\Logon\map.cmd` ||
		a.Status != "compte du domaine PRIVILÉGIÉ (Domain Admins), partie désactivée" {
		t.Errorf("script de GPO : %+v", a)
	}
	if b := got[1]; !b.PartEnabled || b.Status != "compte non nommé, GPO appliquée" {
		t.Errorf("script machine : %+v", b)
	}
	if c := got[2]; c.Name != "NETLOGON : tools/x.vbs:7" || c.GPO != "" || c.Path != `\\dc01\NETLOGON\tools\x.vbs` ||
		c.Status != "compte non reconnu dans l'annuaire, partage NETLOGON" {
		t.Errorf("NETLOGON : %+v", c)
	}
	if n := gposRead(snap); n != 1 {
		t.Errorf("GPO lues : %d", n)
	}
	if out, n := enrichScriptSecrets(&model.Snapshot{}, nil); out == nil || len(out) != 0 || n != 0 {
		t.Errorf("snapshot vide : %+v %d", out, n)
	}
}
