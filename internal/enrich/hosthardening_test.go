// internal/enrich/hosthardening_test.go
//
// Collection host_hardening : ordinateurs retenus (actifs, Windows), rôle,
// valeurs déduites des GPO (modèle de sécurité et Registry.pol, priorité du
// modèle de sécurité dans une même GPO), registre lu pour un DC, défauts.
package enrich

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichHostHardening(t *testing.T) {
	snap := tier1Snapshot(t)
	const ouDC = "OU=Domain Controllers," + base
	gRoot := "CN={55555555-0000-0000-0000-000000000001}," + policies
	gSrv := "CN={55555555-0000-0000-0000-000000000002}," + policies
	recent := collectNow.AddDate(0, 0, -3)
	old := collectNow.AddDate(0, 0, -200)
	logon := func(name string, at time.Time) {
		for i := range snap.Computers {
			if snap.Computers[i].SAMAccountName == name {
				snap.Computers[i].LastLogonTimestamp = &at
			}
		}
	}
	for _, n := range []string{"PAW-T1$", "SRV-APP$", "SRV-T0$", "PC01$"} {
		logon(n, recent)
	}
	logon("SRV-WS$", old) // inactif : écarté
	snap.Computers = append(snap.Computers, model.Computer{
		Principal:   model.Principal{Object: model.Object{DN: "CN=DC01," + ouDC, Name: "DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
		Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
		DNSHostName: "dc01.corp.test", OperatingSystem: "Windows Server 2022 Standard",
	}, model.Computer{
		Principal:   model.Principal{Object: model.Object{DN: "CN=NAS,CN=Computers," + base, Name: "NAS"}, SID: dom.WithRID(1001), SAMAccountName: "NAS$"},
		Account:     model.Account{PrimaryGroupID: 515, Enabled: true, LastLogonTimestamp: &recent},
		DNSHostName: "nas.corp.test", OperatingSystem: "Linux (Samba)",
	})
	const ouPostes = "OU=Postes," + base
	for i := range snap.Computers {
		if snap.Computers[i].SAMAccountName == "PC01$" {
			snap.Computers[i].DN = "CN=PC01," + ouPostes
		}
	}
	snap.Containers.Items = append(snap.Containers.Items, model.Container{
		Object: model.Object{DN: ouDC, Name: "Domain Controllers", ObjectClass: []string{"top", "organizationalUnit"}},
	}, model.Container{
		Object: model.Object{DN: ouPostes, Name: "Postes", ObjectClass: []string{"top", "organizationalUnit"}},
		GPLink: "[LDAP://" + gSrv + ";0]",
	})
	for i := range snap.Containers.Items {
		if strings.EqualFold(snap.Containers.Items[i].DN, base) {
			snap.Containers.Items[i].GPLink += "[LDAP://" + gRoot + ";0]"
		}
	}
	lsa := `System\CurrentControlSet\Control\Lsa\`
	msv := lsa + `MSV1_0\`
	val := func(key, v, src string) model.RegistryValue {
		return model.RegistryValue{Key: key, Type: 4, Value: v, Source: src}
	}
	gpo := func(dn, name string, c model.GPOContent) model.GPO {
		return model.GPO{Object: model.Object{DN: dn, Name: name}, DisplayName: name, Content: &c}
	}
	snap.Containers.GPOs = append(snap.Containers.GPOs,
		gpo(gRoot, "Domaine NTLM", model.GPOContent{SecurityTemplate: true, PolicyFile: true, RegistryValues: []model.RegistryValue{
			val(lsa+"LmCompatibilityLevel", "5", ""),
			val(msv+"NTLMMinClientSec", "537395200", ""),
			val(msv+"NTLMMinServerSec", "537395200", ""),
			val(lsa+"LmCompatibilityLevel", "1", model.RegistrySourcePol), // le modèle de sécurité l'emporte
		}}),
		gpo(gSrv, "Ordinateurs hérités", model.GPOContent{PolicyFile: true, RegistryValues: []model.RegistryValue{
			val(lsa+"LmCompatibilityLevel", "2", model.RegistrySourcePol),
			val(lsa+"NoLMHash", "0", model.RegistrySourcePol),
			val(msv+"AuditReceivingNTLMTraffic", "2", model.RegistrySourcePol),
		}}),
	)
	zero := uint32(0)
	seven := uint32(7)
	snap.DCRegistry = []model.DCRegistry{{Host: "dc01.corp.test", Account: "DC01$", NoLMHash: &zero, AuditNTLMInDomain: &seven}}
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBGPOContent, model.SourceRPCDCRegistry)

	r := Build(snap, collectNow)
	by := map[string]HostHardening{}
	var names []string
	for _, h := range r.HostHardening {
		by[h.Name] = h
		names = append(names, h.Name)
	}
	slices.Sort(names)
	if want := []string{"DC01$", "PAW-T1$", "PC01$", "SRV-APP$", "SRV-T0$"}; !slices.Equal(names, want) || r.Unavailable["host_hardening"] != "" {
		t.Fatalf("ordinateurs : %v (attendu %v) / %v", names, want, r.Unavailable)
	}
	if got := HostHardeningSummary(r.HostHardening); got != "1 contrôleur(s) de domaine, 3 serveur(s) membre(s), 1 poste(s) de travail" {
		t.Errorf("résumé : %s", got)
	}
	paw := by["PAW-T1$"]
	if paw.Role != RoleServer || paw.Tier != Tier1 || paw.LmCompatibilityLevel != 5 || paw.SendsNTLMv1 ||
		paw.LmCompatibilityOrigin != "GPO « Domaine NTLM »" || !paw.NTLMSessionSecure || len(paw.NTLMSessionGaps) != 0 ||
		paw.StoresLMHash || paw.NoLMHashOrigin != "défaut de Windows (aucune GPO ne le configure)" || paw.NTLMAudited {
		t.Errorf("PAW-T1 (GPO du domaine) : %+v", paw)
	}
	pc := by["PC01$"]
	if pc.Role != RoleWorkstation || pc.LmCompatibilityLevel != 2 || !pc.SendsNTLMv1 || pc.SendsLM ||
		pc.LmCompatibilityOrigin != "GPO « Ordinateurs hérités »" || !pc.StoresLMHash || !pc.NTLMAudited || pc.AuditNTLMInDomain != -1 {
		t.Errorf("PC01 (GPO de l'UO Postes, plus proche) : %+v", pc)
	}
	if !slices.Equal(pc.GPOs, []string{"Ordinateurs hérités", "Domaine NTLM"}) {
		t.Errorf("GPO de PC01 : %v", pc.GPOs)
	}
	dc := by["DC01$"]
	if dc.Role != RoleDC || !dc.RegistryRead || !dc.StoresLMHash || dc.NoLMHashOrigin != "registre du DC" ||
		dc.LmCompatibilityLevel != defaultLmCompat || !strings.Contains(dc.LmCompatibilityOrigin, "non configuré") ||
		dc.AuditNTLMInDomain != 7 || !dc.NTLMAudited || dc.NTLMSessionSecure || len(dc.NTLMSessionGaps) != 2 {
		t.Errorf("DC01 (registre) : %+v", dc)
	}

	// Sans contenu des GPO : défauts, collection indisponible.
	snap2 := tier1Snapshot(t)
	for i := range snap2.Computers {
		snap2.Computers[i].LastLogonTimestamp = &recent
	}
	r2 := Build(snap2, collectNow)
	if len(r2.HostHardening) == 0 || r2.Unavailable["host_hardening"] == "" {
		t.Fatalf("sans GPO : %d / %v", len(r2.HostHardening), r2.Unavailable)
	}
	h := r2.HostHardening[0]
	if h.LmCompatibilityLevel != 3 || h.SendsNTLMv1 || h.NoLMHash != 1 || h.NTLMMinClientSec != 0x20000000 ||
		!slices.Equal(h.NTLMSessionGaps, []string{"client : sécurité de session NTLMv2 non exigée", "serveur : sécurité de session NTLMv2 non exigée"}) {
		t.Errorf("défauts : %+v", h)
	}
}

func TestEnrichLSAProtection(t *testing.T) {
	snap := tier1Snapshot(t)
	gRoot := "CN={66666666-0000-0000-0000-000000000001}," + policies
	recent := collectNow.AddDate(0, 0, -1)
	for i := range snap.Computers {
		snap.Computers[i].LastLogonTimestamp = &recent
		switch snap.Computers[i].SAMAccountName {
		case "PC01$":
			snap.Computers[i].OperatingSystem = "Windows 11 Entreprise"
		case "SRV-APP$":
			snap.Computers[i].OperatingSystem = "Windows Server 2025 Standard"
		}
	}
	snap.Computers = append(snap.Computers, model.Computer{
		Principal:   model.Principal{Object: model.Object{DN: "CN=DC01,OU=Domain Controllers," + base, Name: "DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
		Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
		DNSHostName: "dc01.corp.test", OperatingSystem: "Windows Server 2022 Standard",
	})
	for i := range snap.Containers.Items {
		if strings.EqualFold(snap.Containers.Items[i].DN, base) {
			snap.Containers.Items[i].GPLink += "[LDAP://" + gRoot + ";0]"
		}
	}
	// La stratégie RunAsPPL l'emporte sur la valeur directe de la même GPO ;
	// la préférence Credential Guard, ciblée, est écartée.
	snap.Containers.GPOs = append(snap.Containers.GPOs, model.GPO{
		Object: model.Object{DN: gRoot, Name: "LSA"}, DisplayName: "LSA",
		Content: &model.GPOContent{PolicyFile: true, RegistryValues: []model.RegistryValue{
			{Key: model.RegPolicySystem + `\RunAsPPL`, Type: 4, Value: "1", Source: model.RegistrySourcePol},
			{Key: model.RegLsa + `\RunAsPPL`, Type: 4, Value: "0", Source: model.RegistrySourcePol},
			{Key: model.RegPolicyDeviceGuard + `\LsaCfgFlags`, Type: 4, Value: "2", Source: model.RegistrySourceGPP, Filtered: true},
		}},
	})
	one := uint32(1)
	snap.DCRegistry = []model.DCRegistry{{Host: "dc01.corp.test", Account: "DC01$", RunAsPPL: &one}}
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBGPOContent, model.SourceRPCDCRegistry)

	by := map[string]HostHardening{}
	for _, h := range Build(snap, collectNow).HostHardening {
		by[h.Name] = h
	}
	paw := by["PAW-T1$"]
	if paw.RunAsPPL != 1 || !paw.LSAProtected || paw.LSAProtectionState != StateUEFI || paw.RunAsPPLOrigin != "GPO « LSA »" {
		t.Errorf("stratégie prioritaire : %+v", paw)
	}
	// Préférence ciblée écartée : Credential Guard non configuré.
	if paw.LsaCfgFlags != -1 || paw.CredentialGuardState != StateNotConfigured || paw.CredentialGuardEnabled {
		t.Errorf("Credential Guard (Server 2022) : %+v", paw)
	}
	if srv := by["SRV-APP$"]; srv.CredentialGuardState != StateDefault || !srv.CredentialGuardEnabled {
		t.Errorf("Credential Guard (Server 2025) : %+v", srv)
	}
	if pc := by["PC01$"]; pc.CredentialGuardState != StateDefault || !pc.LSAProtected {
		t.Errorf("Windows 11 Entreprise : %+v", pc)
	}
	dc := by["DC01$"]
	if dc.RunAsPPL != 1 || dc.RunAsPPLOrigin != "registre du DC" || dc.CredentialGuardState != StateNA || dc.CredentialGuardEnabled {
		t.Errorf("DC01 : %+v", dc)
	}

	// Sans GPO : non configuré ; poste Windows 11 signalé à part.
	snap.Containers.GPOs = snap.Containers.GPOs[:len(snap.Containers.GPOs)-1]
	snap.DCRegistry = nil
	by = map[string]HostHardening{}
	for _, h := range Build(snap, collectNow).HostHardening {
		by[h.Name] = h
	}
	if pc := by["PC01$"]; pc.LSAProtectionState != StateDefaultClient || pc.LSAProtected {
		t.Errorf("Windows 11 sans GPO : %+v", pc)
	}
	if paw := by["PAW-T1$"]; paw.LSAProtectionState != StateNotConfigured || paw.RunAsPPL != -1 {
		t.Errorf("Server 2022 sans GPO : %+v", paw)
	}
}
