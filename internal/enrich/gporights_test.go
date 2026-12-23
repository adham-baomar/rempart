// internal/enrich/gporights_test.go
//
// Collection gpo_user_rights sur la structure de tier1_test.go, complétée
// d'un DC et de trois GPO :
//
//	« DC Rights »     liée à OU=Domain Controllers : SeDebug à alice (hors
//	                  Tier 0) et aux Administrateurs (BUILTIN, Tier 0 sur un DC),
//	                  SeImpersonate aux SID de service seulement ;
//	« Domain Rights » liée à la racine : SeBackup à Utilisateurs du domaine,
//	                  SeServiceLogonRight au compte Administrator (Tier 0) et à
//	                  un nom inconnu, SeShutdown (ignoré) ;
//	« Off »           liée par un lien désactivé : jamais appliquée.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichGPOUserRights(t *testing.T) {
	snap := tier1Snapshot(t)
	const ouDC = "OU=Domain Controllers," + base
	gDC := "CN={22222222-0000-0000-0000-000000000001}," + policies
	gDom := "CN={22222222-0000-0000-0000-000000000002}," + policies
	gOff := "CN={22222222-0000-0000-0000-000000000003}," + policies
	snap.Computers = append(snap.Computers, model.Computer{
		Principal:   model.Principal{Object: model.Object{DN: "CN=DC01," + ouDC, Name: "DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
		Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
		DNSHostName: "dc01.corp.test", OperatingSystem: "Windows Server 2022 Standard",
	})
	snap.Containers.Items = append(snap.Containers.Items, model.Container{
		Object: model.Object{DN: ouDC, Name: "Domain Controllers", ObjectClass: []string{"top", "organizationalUnit"}},
		GPLink: "[LDAP://" + strings.ToLower(gDC) + ";0][LDAP://" + gOff + ";1]",
	})
	for i := range snap.Containers.Items {
		if strings.EqualFold(snap.Containers.Items[i].DN, base) {
			snap.Containers.Items[i].GPLink += "[LDAP://" + gDom + ";2]" // appliqué : ignore le blocage
		}
	}
	rights := func(r ...model.UserRight) *model.GPOContent {
		return &model.GPOContent{SecurityTemplate: true, UserRights: r}
	}
	snap.Containers.GPOs = append(snap.Containers.GPOs,
		model.GPO{Object: model.Object{DN: gDC, Name: "{d1}"}, DisplayName: "DC Rights", Content: rights(
			model.UserRight{Right: "SeDebugPrivilege", Trustees: []string{"*S-1-5-32-544", "*" + sidAlice.String()}},
			model.UserRight{Right: "SeImpersonatePrivilege", Trustees: []string{"*S-1-5-19", "*S-1-5-20", "*S-1-5-6", "*S-1-5-32-568"}},
		)},
		model.GPO{Object: model.Object{DN: gDom, Name: "{d2}"}, DisplayName: "Domain Rights", Content: rights(
			model.UserRight{Right: "SeBackupPrivilege", Trustees: []string{"*" + sidDU.String()}},
			model.UserRight{Right: "SeServiceLogonRight", Trustees: []string{`CORP\Administrator`, "ghost", "*S-1-5-80-1"}},
			model.UserRight{Right: "SeShutdownPrivilege", Trustees: []string{"*S-1-1-0"}},
		)},
		model.GPO{Object: model.Object{DN: gOff, Name: "{d3}"}, DisplayName: "Off", Content: rights(
			model.UserRight{Right: "SeDebugPrivilege", Trustees: []string{"*S-1-1-0"}},
		)},
	)
	r := Build(snap, collectNow)
	byName := map[string]GPOUserRight{}
	for _, u := range r.GPOUserRights {
		byName[u.Name] = u
	}
	if len(r.GPOUserRights) != 5 {
		t.Fatalf("%d droits : %+v", len(r.GPOUserRights), r.GPOUserRights)
	}
	debug := byName["DC Rights / SeDebugPrivilege"]
	if !debug.Dangerous || debug.DomainControllers != 1 || !slices.Equal(debug.Tier0Hosts, []string{"DC01$"}) ||
		debug.OtherHostsCount != 0 || !slices.Equal(debug.OutsideTier0, []string{"alice"}) || len(debug.Trustees) != 2 {
		t.Errorf("SeDebug sur le DC : %+v", debug)
	}
	if imp := byName["DC Rights / SeImpersonatePrivilege"]; len(imp.OutsideTier0) != 0 || len(imp.Trustees) != 4 {
		t.Errorf("SID de service : %+v", imp)
	}
	backup := byName["Domain Rights / SeBackupPrivilege"]
	if !slices.Contains(backup.OpenToAll, "Domain Users") || backup.OtherHostsCount == 0 || !slices.Contains(backup.Tier0Hosts, "DC01$") ||
		!slices.Contains(backup.Tier0Hosts, "CA01$") || slices.Contains(backup.OtherHosts, "CA01$") {
		t.Errorf("SeBackup à Utilisateurs du domaine : %+v", backup)
	}
	svc := byName["Domain Rights / SeServiceLogonRight"]
	if !svc.LogonRight || svc.Dangerous || !slices.Equal(svc.Tier0Domain, []string{"Administrator"}) ||
		!slices.Equal(svc.OutsideTier0, []string{"ghost (non résolu)"}) || svc.RightLabel != "Ouvrir une session en tant que service" {
		t.Errorf("SeServiceLogonRight : %+v", svc)
	}
	if off := byName["Off / SeDebugPrivilege"]; off.Computers != 0 || off.Linked {
		t.Errorf("GPO à lien désactivé : %+v", off)
	}
	if _, ok := byName["Domain Rights / SeShutdownPrivilege"]; ok {
		t.Error("SeShutdown ne devrait pas être retenu")
	}
	if r.Examined["gpo_user_rights"] != 3 {
		t.Errorf("modèles lus : %d", r.Examined["gpo_user_rights"])
	}
}
