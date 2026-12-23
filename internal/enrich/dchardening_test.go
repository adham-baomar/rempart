// internal/enrich/dchardening_test.go
//
// Collection dc_hardening : DC01 sans registre lu (valeurs déduites des GPO :
// conflit au même niveau, lien appliqué de la racine prioritaire, défauts) et
// DC02 avec registre lu (valeurs réelles, non configuré = défaut).
package enrich

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichDCHardening(t *testing.T) {
	snap := tier1Snapshot(t)
	const ouDC = "OU=Domain Controllers," + base
	gDDCP := "CN={44444444-0000-0000-0000-000000000001}," + policies
	gHard := "CN={44444444-0000-0000-0000-000000000002}," + policies
	gRoot := "CN={44444444-0000-0000-0000-000000000003}," + policies
	gWeak := "CN={44444444-0000-0000-0000-000000000004}," + policies
	dcAt := func(name string, rid uint32) model.Computer {
		return model.Computer{
			Principal:   model.Principal{Object: model.Object{DN: "CN=" + name + "," + ouDC, Name: name}, SID: dom.WithRID(rid), SAMAccountName: name + "$"},
			Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
			DNSHostName: strings.ToLower(name) + ".corp.test", OperatingSystem: "Windows Server 2022 Standard",
		}
	}
	snap.Computers = append(snap.Computers, dcAt("DC01", 1000), dcAt("DC02", 1001))
	snap.Containers.Items = append(snap.Containers.Items, model.Container{
		Object: model.Object{DN: ouDC, Name: "Domain Controllers", ObjectClass: []string{"top", "organizationalUnit"}},
		GPLink: "[LDAP://" + gDDCP + ";0][LDAP://" + gHard + ";0][LDAP://" + gWeak + ";0]",
	})
	for i := range snap.Containers.Items {
		if strings.EqualFold(snap.Containers.Items[i].DN, base) {
			snap.Containers.Items[i].GPLink += "[LDAP://" + gRoot + ";2]"
		}
	}
	reg := func(key string, v string) model.RegistryValue {
		return model.RegistryValue{Key: key, Type: 4, Value: v}
	}
	ntds := `System\CurrentControlSet\Services\NTDS\Parameters\`
	lsa := `System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel`
	kdc := `Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters\`
	gpo := func(dn, name string, c model.GPOContent) model.GPO {
		c.SecurityTemplate = true
		return model.GPO{Object: model.Object{DN: dn, Name: name}, DisplayName: name, Content: &c}
	}
	snap.Containers.GPOs = append(snap.Containers.GPOs,
		gpo(gDDCP, "Default Domain Controllers Policy", model.GPOContent{RegistryValues: []model.RegistryValue{
			reg(ntds+"LDAPServerIntegrity", "1"), reg(`System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature`, "1")}}),
		gpo(gHard, "DC Hardening", model.GPOContent{RegistryValues: []model.RegistryValue{reg(ntds+"LDAPServerIntegrity", "2"), reg(ntds+"LdapEnforceChannelBinding", "1"),
			{Key: kdc + "EnableCbacAndArmor", Type: 4, Value: "1", Source: model.RegistrySourcePol},
			{Key: kdc + "CbacAndArmorLevel", Type: 4, Value: "3", Source: model.RegistrySourcePol}}}),
		gpo(gWeak, "Weak", model.GPOContent{RegistryValues: []model.RegistryValue{reg(lsa, "2")}, Services: []model.ServiceSetting{{Name: "Spooler", Start: 2}}}),
		gpo(gRoot, "Root Enforced", model.GPOContent{RegistryValues: []model.RegistryValue{reg(lsa, "5")}, Services: []model.ServiceSetting{{Name: "spooler", Start: 4}}}),
	)
	two, five, one := uint32(2), uint32(5), uint32(1)
	snap.DCRegistry = []model.DCRegistry{
		{Host: "dc02.corp.test", Account: "DC02$", LDAPServerIntegrity: &two, LmCompatibilityLevel: &five, SMBRequireSignature: &one,
			SpoolerStart: &two, SpoolerState: model.SpoolerStateStopped, KDCEnableCbacAndArmor: &one},
	}
	ubr := uint32(4300)
	snap.DCRegistry[0].BuildNumber, snap.DCRegistry[0].UBR = "20348", &ubr
	snap.RPCProbes = []model.RPCProbe{{Host: "dc02.corp.test", Account: "DC02$", Interfaces: []model.RPCInterfaceProbe{
		{Protocol: "MS-EFSR", Pipe: "efsrpc", Status: model.RPCProbeAbsent},
		{Protocol: "MS-EFSR", Pipe: "lsarpc", UUID: lsarpcUUID, Status: model.RPCProbeExposed},
		{Protocol: "MS-DFSNM", Pipe: "netdfs", UUID: dfsnmUUID, Status: model.RPCProbeError, Detail: "délai"},
	}}}
	for i := range snap.Containers.GPOs {
		if g := &snap.Containers.GPOs[i]; g.DisplayName == "Default Domain Controllers Policy" {
			g.Content.RegistryValues = append(g.Content.RegistryValues,
				reg(`System\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods`, "31"))
		}
	}
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBGPOContent, model.SourceRPCDCRegistry)

	r := Build(snap, collectNow)
	by := map[string]DCHardening{}
	for _, h := range r.DCHardening {
		by[h.Name] = h
	}
	if len(r.DCHardening) != 2 || r.Unavailable["dc_hardening"] != "" {
		t.Fatalf("%+v / %v", r.DCHardening, r.Unavailable)
	}
	d1 := by["DC01$"]
	if d1.RegistryRead || d1.LDAPSigning != 1 || d1.LDAPSigningRequired || !strings.Contains(d1.LDAPSigningOrigin, "concurrentes") {
		t.Errorf("signature LDAP (conflit) : %+v", d1)
	}
	if d1.ChannelBinding != 1 || d1.ChannelBindingAlways || d1.ChannelBindingOrigin != "GPO « DC Hardening »" {
		t.Errorf("liaison de canal : %+v", d1)
	}
	if d1.LmCompatibilityLevel != 5 || d1.NTLMv1Accepted || d1.LmCompatibilityOrigin != "GPO « Root Enforced »" {
		t.Errorf("LmCompatibilityLevel (lien appliqué prioritaire) : %+v", d1)
	}
	if !d1.SMBSigningRequired || d1.SpoolerStart != 4 || d1.SpoolerActive || d1.SpoolerState != "unknown" || d1.SpoolerStartLabel != "désactivé" {
		t.Errorf("SMB et Spouleur : %+v", d1)
	}
	if d1.KDCArmorLevel != 3 || !d1.KDCArmorSupported || d1.KDCArmorOrigin != "GPO « DC Hardening »" || d1.KDCArmorLabel != "refuser les demandes non blindées" {
		t.Errorf("blindage Kerberos (GPO) : %+v", d1)
	}
	d2 := by["DC02$"]
	if d2.KDCArmorLevel != 1 || !d2.KDCArmorSupported || !strings.Contains(d2.KDCArmorOrigin, "registre du DC") {
		t.Errorf("blindage Kerberos (registre, niveau absent) : %+v", d2)
	}
	if !d2.RegistryRead || !d2.LDAPSigningRequired || d2.ChannelBinding != 0 || !strings.Contains(d2.ChannelBindingOrigin, "non configuré") ||
		d2.NTLMv1Accepted || !d2.SMBSigningRequired || d2.SpoolerState != "stopped" || !d2.SpoolerActive || d2.SpoolerStartOrigin != "registre du DC" {
		t.Errorf("DC02 (registre) : %+v", d2)
	}

	if d1.CoercionProbed || len(d1.CoercionExposed) != 0 || !d1.SchannelUPNMapping || d1.SchannelMappingOrigin != "GPO « Default Domain Controllers Policy »" {
		t.Errorf("DC01 coercition et Schannel (GPO) : %+v", d1)
	}
	if d1.StrongMapping != StrongMappingUnknown {
		t.Errorf("DC01 mappage fort sans registre : %+v", d1)
	}
	if !d2.CoercionProbed || len(d2.CoercionExposed) != 1 || d2.CoercionExposed[0] != `MS-EFSR (\pipe\lsarpc)` || len(d2.CoercionUntested) != 1 {
		t.Errorf("DC02 coercition : %+v", d2)
	}
	if !d2.StrongMappingEnforced || d2.WindowsVersion != "20348.4300" || d2.SchannelUPNMapping {
		t.Errorf("DC02 mappage : %+v", d2)
	}

	// Sans GPO ni registre : défauts, collection indisponible.
	snap2 := tier1Snapshot(t)
	snap2.Computers = append(snap2.Computers, dcAt("DC01", 1000))
	r2 := Build(snap2, collectNow)
	if len(r2.DCHardening) != 1 || r2.DCHardening[0].KDCArmorSupported || r2.DCHardening[0].KDCArmorLabel != "non pris en charge" || !r2.DCHardening[0].NTLMv1Accepted || !r2.DCHardening[0].SpoolerActive || r2.Unavailable["dc_hardening"] == "" {
		t.Errorf("défauts : %+v / %v", r2.DCHardening, r2.Unavailable)
	}
}

const (
	lsarpcUUID = "c681d488-d850-11d0-8c52-00c04fd90f7e"
	dfsnmUUID  = "4fc742e0-4a10-11cf-8273-00aa004ae673"
)

func TestRPCFilterEffect(t *testing.T) {
	block := func(u string) model.RPCFilter {
		return model.RPCFilter{Action: model.RPCFilterBlock, Conditions: 1, Interfaces: []string{u}}
	}
	permitDA := model.RPCFilter{Action: model.RPCFilterPermit, Conditions: 2, UserToken: true, Interfaces: []string{dfsnmUUID}}
	permitAll := model.RPCFilter{Action: model.RPCFilterPermit, Conditions: 1, Interfaces: []string{dfsnmUUID}}
	cases := []struct {
		name    string
		filters []model.RPCFilter
		uuid    string
		want    string
	}{
		{"aucun filtre", nil, lsarpcUUID, rpcFilterNone},
		{"blocage", []model.RPCFilter{block(lsarpcUUID)}, lsarpcUUID, rpcFilterBlocked},
		{"autre interface", []model.RPCFilter{block(lsarpcUUID)}, dfsnmUUID, rpcFilterNone},
		{"blocage + autorisation Admins du domaine", []model.RPCFilter{permitDA, block(dfsnmUUID)}, dfsnmUUID, rpcFilterRestrict},
		{"autorisation sans blocage", []model.RPCFilter{permitDA}, dfsnmUUID, rpcFilterNone},
		{"autorisation générale annule le blocage", []model.RPCFilter{permitAll, block(dfsnmUUID)}, dfsnmUUID, rpcFilterNone},
	}
	for _, c := range cases {
		if got := rpcFilterEffect(c.filters, c.uuid); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
	}
}

func TestCoercionWithFilters(t *testing.T) {
	snap := tier1Snapshot(t)
	dcAt := func(name string, rid uint32) model.Computer {
		return model.Computer{
			Principal:   model.Principal{Object: model.Object{DN: "CN=" + name + ",OU=Domain Controllers," + base, Name: name}, SID: dom.WithRID(rid), SAMAccountName: name + "$"},
			Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
			DNSHostName: strings.ToLower(name) + ".corp.test",
		}
	}
	snap.Computers = append(snap.Computers, dcAt("DC01", 1000), dcAt("DC02", 1001))
	snap.DCRegistry = []model.DCRegistry{{Host: "dc02.corp.test", Account: "DC02$", RPCFiltersRead: true, RPCFilters: []model.RPCFilter{
		{Action: model.RPCFilterBlock, Conditions: 1, Interfaces: []string{lsarpcUUID}},
		{Action: model.RPCFilterPermit, Conditions: 2, UserToken: true, Interfaces: []string{dfsnmUUID}},
		{Action: model.RPCFilterBlock, Conditions: 1, Interfaces: []string{dfsnmUUID}},
	}}}
	probe := func(acct string) model.RPCProbe {
		return model.RPCProbe{Host: acct, Account: acct, Interfaces: []model.RPCInterfaceProbe{
			{Protocol: "MS-EFSR", Pipe: "lsarpc", UUID: lsarpcUUID, Status: model.RPCProbeExposed},
			{Protocol: "MS-DFSNM", Pipe: "netdfs", UUID: dfsnmUUID, Status: model.RPCProbeExposed},
		}}
	}
	snap.RPCProbes = []model.RPCProbe{probe("DC02$"), probe("DC01$")}
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBGPOContent, model.SourceRPCDCRegistry)
	by := map[string]DCHardening{}
	for _, h := range Build(snap, collectNow).DCHardening {
		by[h.Name] = h
	}
	d2 := by["DC02$"]
	if len(d2.CoercionExposed) != 0 || len(d2.CoercionFiltered) != 2 || d2.CoercionFiltersUnknown ||
		!strings.Contains(strings.Join(d2.CoercionFiltered, "|"), "réservée par filtre RPC") {
		t.Errorf("DC02 filtré : %+v", d2)
	}
	// DC01 : registre non lu, les filtres sont inconnus, la liaison reste exposée.
	d1 := by["DC01$"]
	if len(d1.CoercionExposed) != 2 || !d1.CoercionFiltersUnknown || len(d1.CoercionFiltered) != 0 {
		t.Errorf("DC01 sans registre : %+v", d1)
	}
}
