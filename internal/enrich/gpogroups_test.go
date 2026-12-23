// internal/enrich/gpogroups_test.go
//
// Collection gpo_local_groups sur la structure de tier1_test.go, complétée
// d'un DC et de trois GPO :
//
//	« DC Groups »     liée à OU=Domain Controllers : groupes restreints
//	                  Administrateurs = Admins du domaine, alice, Administrator
//	                  (compte local) ; GG-ADM-T1 membre de Bureau à distance ;
//	                  Admins du domaine = alice (groupe du domaine, DC seuls) ;
//	« Domain Groups » liée à la racine (appliquée) : préférences
//	                  Administrateurs (built-in) avec GG-ADM-T1, Helpdesk T2,
//	                  Utilisateurs du domaine, %DomainName%\Domain Admins (sans
//	                  SID), un membre retiré, un ciblage ; Bureau à distance
//	                  désactivé ; groupe « Users » non suivi ;
//	« Off »           liée par un lien désactivé.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichGPOLocalGroups(t *testing.T) {
	snap := tier1Snapshot(t)
	const ouDC = "OU=Domain Controllers," + base
	gDC := "CN={33333333-0000-0000-0000-000000000001}," + policies
	gDom := "CN={33333333-0000-0000-0000-000000000002}," + policies
	gOff := "CN={33333333-0000-0000-0000-000000000003}," + policies
	snap.Computers = append(snap.Computers, model.Computer{
		Principal:   model.Principal{Object: model.Object{DN: "CN=DC01," + ouDC, Name: "DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
		Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
		DNSHostName: "dc01.corp.test", OperatingSystem: "Windows Server 2022 Standard",
	})
	snap.Containers.Items = append(snap.Containers.Items, model.Container{
		Object: model.Object{DN: ouDC, Name: "Domain Controllers", ObjectClass: []string{"top", "organizationalUnit"}},
		GPLink: "[LDAP://" + gDC + ";0][LDAP://" + gOff + ";1]",
	})
	for i := range snap.Containers.Items {
		if strings.EqualFold(snap.Containers.Items[i].DN, base) {
			snap.Containers.Items[i].GPLink += "[LDAP://" + gDom + ";2]"
		}
	}
	admT1 := dom.WithRID(3503).String()
	snap.Containers.GPOs = append(snap.Containers.GPOs,
		model.GPO{Object: model.Object{DN: gDC, Name: "{e1}"}, DisplayName: "DC Groups", Content: &model.GPOContent{
			SecurityTemplate: true,
			RestrictedGroups: []model.RestrictedGroup{
				{Group: "*S-1-5-32-544", MembersSet: true, Members: []string{"*" + sidDA.String(), "*" + sidAlice.String(), "Administrator"}},
				{Group: `CORP\GG-ADM-T1`, MemberOf: []string{"*S-1-5-32-555", "*S-1-5-32-545"}},
				{Group: "*" + sidDA.String(), MembersSet: true, Members: []string{"alice"}},
				{Group: "Inconnu", MembersSet: true, Members: []string{"alice"}},
			},
		}},
		model.GPO{Object: model.Object{DN: gDom, Name: "{e2}"}, DisplayName: "Domain Groups", Content: &model.GPOContent{
			LocalGroups: []model.LocalGroupPref{
				{File: "Machine/Preferences/Groups/Groups.xml", Name: "Administrators (built-in)", GroupName: "Administrators (built-in)",
					GroupSID: "S-1-5-32-544", Action: "U", Filtered: true, Members: []model.LocalGroupMember{
						{Name: `CORP\GG-ADM-T1`, SID: admT1, Action: "ADD"},
						{Name: `CORP\Helpdesk T2`, Action: "ADD"},
						{Name: `CORP\Domain Users`, SID: sidDU.String(), Action: "ADD"},
						{Name: `%DomainName%\Domain Admins`, Action: "ADD"},
						{Name: `CORP\alice`, SID: sidAlice.String(), Action: "REMOVE"},
					}},
				{File: "Machine/Preferences/Groups/Groups.xml", Name: "Remote Desktop Users", GroupName: "Remote Desktop Users", Disabled: true,
					Members: []model.LocalGroupMember{{Name: "CORP\\alice", Action: "ADD"}}},
				{File: "Machine/Preferences/Groups/Groups.xml", Name: "Users", GroupName: "Users (built-in)", GroupSID: "S-1-5-32-545",
					Members: []model.LocalGroupMember{{Name: "CORP\\alice", Action: "ADD"}}},
			},
		}},
		model.GPO{Object: model.Object{DN: gOff, Name: "{e3}"}, DisplayName: "Off", Content: &model.GPOContent{
			SecurityTemplate: true,
			RestrictedGroups: []model.RestrictedGroup{{Group: "Administrateurs", MembersSet: true, Members: []string{"*S-1-1-0"}}},
		}},
	)
	r := Build(snap, collectNow)
	by := map[string]GPOLocalGroup{}
	var names []string
	for _, g := range r.GPOLocalGroups {
		by[g.Name] = g
		names = append(names, g.Name)
	}
	if len(r.GPOLocalGroups) != 5 {
		t.Fatalf("%d objets : %q", len(r.GPOLocalGroups), names)
	}

	adm := by["DC Groups / Administrators (groupes restreints)"]
	if adm.Role != "admin" || !adm.Replace || adm.DomainControllers != 1 || !slices.Equal(adm.Tier0Hosts, []string{"DC01$"}) ||
		!slices.Equal(adm.OutsideTier0, []string{"alice"}) || !slices.Equal(adm.Tier0Domain, []string{"Domain Admins"}) ||
		!slices.Contains(adm.Members, "Administrator (compte local)") || adm.Source != SourceRestrictedGroups {
		t.Errorf("Administrateurs des DC : %+v", adm)
	}
	rdp := by["DC Groups / Remote Desktop Users (groupes restreints)"]
	if rdp.Role != "remote" || rdp.Replace || !slices.Equal(rdp.Members, []string{"GG-ADM-T1"}) || !slices.Equal(rdp.OutsideTier0, []string{"GG-ADM-T1"}) {
		t.Errorf("Bureau à distance (Memberof) : %+v", rdp)
	}
	da := by["DC Groups / Domain Admins (groupes restreints)"]
	if !da.DomainGroup || da.Role != "admin" || da.Computers != 1 || !slices.Equal(da.OutsideTier0, []string{"alice"}) {
		t.Errorf("Admins du domaine imposés : %+v", da)
	}

	pref := by["Domain Groups / Administrators (préférences)"]
	if pref.Source != SourceGroupPreferences || pref.Replace || !pref.Filtered || len(pref.Members) != 4 ||
		!slices.Equal(pref.OutsideTier0, []string{"GG-ADM-T1", "Helpdesk T2", "Domain Users"}) ||
		!slices.Equal(pref.OpenToAll, []string{"Domain Users"}) || !slices.Equal(pref.Tier0Domain, []string{"Domain Admins"}) ||
		!slices.Equal(pref.BelowTier1, []string{"Helpdesk T2"}) {
		t.Errorf("préférences Administrateurs : %+v", pref)
	}
	if !slices.Contains(pref.Tier0Hosts, "DC01$") || !slices.Contains(pref.Tier0Hosts, "CA01$") || !slices.Contains(pref.Tier0Hosts, "SRV-T0$") ||
		!slices.Equal(pref.Tier1Hosts, []string{"PAW-T1$"}) || !slices.Contains(pref.OtherHosts, "PAW-T1$") || !slices.Contains(pref.OtherHosts, "PC01$") ||
		pref.Computers != pref.OtherHostsCount+len(pref.Tier0Hosts) {
		t.Errorf("portée des préférences : %+v", pref)
	}
	if off := by["Off / Administrators (groupes restreints)"]; off.Computers != 0 || off.Linked || len(off.OpenToAll) != 1 {
		t.Errorf("GPO à lien désactivé : %+v", off)
	}
	if r.Examined["gpo_local_groups"] != 3 {
		t.Errorf("GPO examinées : %d", r.Examined["gpo_local_groups"])
	}

	// Graphe d'attaque : Utilisateurs du domaine, administrateurs par GPO d'un
	// serveur Tier 0, l'atteignent ; préférence ciblée, donc conditionnel.
	var open *ControlPath
	// Sans les modèles AD CS, qui donnent à ce principal un chemin certain.
	paths := r.Directory.AttackPaths(r.ControlEdges, r.Directory.HopEdges(snap, nil, nil, nil, r.GPOLocalGroups))
	for i := range paths {
		if paths[i].Name == "Domain Users" {
			open = &paths[i]
		}
	}
	if open == nil || !open.ViaLocalAdmin || !open.Conditional || !open.OpenToAll || open.Length != 1 ||
		(open.Target != "CA01$" && open.Target != "SRV-T0$") {
		t.Errorf("administrateur local dans le graphe : %+v", open)
	}

	// Sans UO Tier 1 : BelowTier1 vide.
	snap2 := tier1Snapshot(t)
	snap2.Containers.GPOs = append(snap2.Containers.GPOs, snap.Containers.GPOs[len(snap.Containers.GPOs)-2])
	for i := range snap2.Containers.Items {
		if strings.EqualFold(snap2.Containers.Items[i].DN, base) {
			snap2.Containers.Items[i].GPLink += "[LDAP://" + gDom + ";2]"
		}
	}
	r2 := BuildWith(snap2, collectNow, Options{Tier1OUs: []string{"OU=Absente," + base}})
	if len(r2.GPOLocalGroups) != 1 || len(r2.GPOLocalGroups[0].BelowTier1) != 0 {
		t.Errorf("sans Tier 1 : %+v", r2.GPOLocalGroups)
	}
}

func TestCleanGroupName(t *testing.T) {
	for in, want := range map[string]string{
		"Administrators (built-in)": "Administrators",
		`BUILTIN\Administrateurs`:   "Administrateurs",
		"Remote Desktop Users":      "Remote Desktop Users",
		`%DomainName%\GG`:           "GG",
	} {
		if got := cleanGroupName(in); got != want {
			t.Errorf("%q : %q", in, got)
		}
	}
	if stripGPPVariables(`%DomainName%\GG`) != "GG" || stripGPPVariables(`CORP\GG`) != `CORP\GG` {
		t.Error("stripGPPVariables")
	}
}
