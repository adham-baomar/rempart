package enrich

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestEnrichAudit(t *testing.T) {
	snap := tier1Snapshot(t)
	const ouDC = "OU=Domain Controllers," + base
	gDC := "CN={55555555-0000-0000-0000-000000000001}," + policies
	gDC2 := "CN={55555555-0000-0000-0000-000000000002}," + policies
	dc := func(name string, rid uint32, ou string) model.Computer {
		return model.Computer{
			Principal:   model.Principal{Object: model.Object{DN: "CN=" + name + "," + ou, Name: name}, SID: dom.WithRID(rid), SAMAccountName: name + "$"},
			Account:     model.Account{PrimaryGroupID: 516, Enabled: true, UserAccountControl: model.UACServerTrustAccount},
			DNSHostName: strings.ToLower(name) + ".corp.test",
		}
	}
	snap.Computers = append(snap.Computers, dc("DC01", 1000, ouDC))
	// Serveur d'autorité, hors UO des DC, sans GPO d'audit.
	ca := dc("AUDCA", 1002, "CN=Computers,"+base)
	ca.UserAccountControl = model.UACWorkstationTrustAccount
	snap.Computers = append(snap.Computers, ca)
	snap.ADCS = &model.ADCS{EnrollmentServices: []model.EnrollmentService{{CAName: "AUDCA", DNSHostName: "audca.corp.test"}}}

	const (
		guidLogon = "0cce9215-69ae-11d9-bed3-505054503030"
		guidKerb  = "0cce9242-69ae-11d9-bed3-505054503030"
	)
	// Deux GPO au même niveau : la moins complète l'emporte sur l'ouverture
	// de session ; Kerberos n'est défini que par la première.
	snap.Containers.Items = append(snap.Containers.Items, model.Container{
		Object: model.Object{DN: ouDC, Name: "Domain Controllers", ObjectClass: []string{"top", "organizationalUnit"}},
		GPLink: "[LDAP://" + gDC + ";0][LDAP://" + gDC2 + ";0]",
	})
	snap.Containers.GPOs = append(snap.Containers.GPOs,
		model.GPO{Object: model.Object{DN: gDC, Name: "DC Audit"}, DisplayName: "DC Audit", Content: &model.GPOContent{AuditFile: true, AuditPolicy: []model.AuditSetting{
			{GUID: guidLogon, Value: 3}, {GUID: guidKerb, Value: 3}}}},
		model.GPO{Object: model.Object{DN: gDC2, Name: "Weak Audit"}, DisplayName: "Weak Audit", Content: &model.GPOContent{AuditFile: true, AuditPolicy: []model.AuditSetting{
			{GUID: guidLogon, Value: 1}}}},
	)
	snap.Meta.Sources = append(snap.Meta.Sources, model.SourceSMBGPOContent)
	r := Build(snap, collectNow)
	if r.Unavailable["audit_policy"] != "" {
		t.Fatalf("collection indisponible : %q", r.Unavailable["audit_policy"])
	}
	by := map[string]AuditPolicy{}
	for _, p := range r.AuditPolicy {
		by[p.Name+"/"+p.Role] = p
	}
	if len(r.AuditPolicy) != 2 {
		t.Fatalf("%+v", r.AuditPolicy)
	}
	d := by["DC01$/dc"]
	joined := strings.Join(d.Missing, "|")
	if !d.Evaluated || d.Checked != len(dcAuditRequirements) || !strings.Contains(joined, "Ouverture de session : exigé réussite et échec, effectif réussite (GPO « Weak Audit » (GPO concurrentes") {
		t.Errorf("DC01 : %+v", d)
	}
	if strings.Contains(joined, "Service d'authentification Kerberos") {
		t.Errorf("Kerberos défini en réussite et échec, ne doit pas manquer : %s", joined)
	}
	// Sous-catégories non définies : défaut de Windows (v1.9).
	if !strings.Contains(joined, "Autres événements de gestion des comptes : exigé réussite, effectif aucun audit (défaut de Windows") ||
		strings.Contains(joined, "Gestion des groupes de sécurité") || strings.Contains(joined, "Ouverture de session spéciale") {
		t.Errorf("sous-catégorie non définie : %s", joined)
	}
	if d.LegacyApplied || d.Defaulted != len(dcAuditRequirements)-2 {
		t.Errorf("DC01 : stratégie de base %v, défauts %d", d.LegacyApplied, d.Defaulted)
	}
	// Autorité sans GPO d'audit : seuls les vrais manques par rapport aux
	// défauts de Windows (services de certification, échecs de gestion des
	// comptes, création de processus).
	c := by["AUDCA$/ca"]
	cj := strings.Join(c.Missing, "|")
	if c.Evaluated || len(c.Missing) != 3 || c.Defaulted != len(caAuditRequirements) ||
		!strings.Contains(cj, "Services de certification : exigé réussite et échec, effectif aucun audit (défaut de Windows") ||
		!strings.Contains(cj, "Gestion des comptes d'utilisateurs : exigé réussite et échec, effectif réussite") ||
		!strings.Contains(cj, "Création du processus") {
		t.Errorf("AUDCA sans GPO d'audit : %+v", c)
	}

	// Sans contenu des GPO : collection indisponible.
	snap2 := tier1Snapshot(t)
	if r := Build(snap2, collectNow); r.Unavailable["audit_policy"] == "" {
		t.Error("collection disponible sans smb_gpo_content")
	}
}

func TestEnrichDomainRecycleBin(t *testing.T) {
	snap := tier1Snapshot(t)
	snap.Domain.ForestFunctionalLevel = FunctionalLevel2016
	if d := enrichDomain(snap)[0]; d.RecycleBinKnown {
		t.Errorf("sans forêt : %+v", d)
	}
	snap.Forest = &model.Forest{RecycleBin: &model.RecycleBinState{Present: true}}
	if d := enrichDomain(snap)[0]; !d.RecycleBinKnown || d.RecycleBinEnabled || !d.RecycleBinAvailable {
		t.Errorf("désactivée : %+v", d)
	}
	snap.Forest.RecycleBin.Enabled = true
	if d := enrichDomain(snap)[0]; !d.RecycleBinEnabled {
		t.Errorf("activée : %+v", d)
	}
	snap.Domain.ForestFunctionalLevel = FunctionalLevel2003
	snap.Forest.RecycleBin.Enabled = false
	if d := enrichDomain(snap)[0]; d.RecycleBinAvailable {
		t.Errorf("niveau 2003 : %+v", d)
	}
}

// Stratégie d'audit de base ([Event Audit]) : prise en compte sans stratégie
// avancée, ignorée avec, sauf si une GPO désactive le forçage des
// sous-catégories (SCENoApplyLegacyAuditPolicy = 0).
func TestLegacyAudit(t *testing.T) {
	legacy := &model.GPO{DisplayName: "Legacy", Content: &model.GPOContent{SecurityTemplate: true,
		LegacyAudit: map[string]int{"auditobjectaccess": 3, "auditaccountmanage": 3, "auditprocesstracking": 1}}}
	advanced := &model.GPO{DisplayName: "Advanced", Content: &model.GPOContent{AuditFile: true,
		AuditPolicy: []model.AuditSetting{{GUID: "0cce9215-69ae-11d9-bed3-505054503030", Value: 3}}}}
	noForce := &model.GPO{DisplayName: "NoForce", Content: &model.GPOContent{RegistryValues: []model.RegistryValue{
		{Key: `System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy`, Type: 4, Value: "0"}}}}
	force := &model.GPO{DisplayName: "Force", Content: &model.GPOContent{RegistryValues: []model.RegistryValue{
		{Key: `System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy`, Type: 4, Value: "1"}}}}
	if !legacyAuditApplies([]appliedGPO{{gpo: legacy}}) {
		t.Error("sans stratégie avancée : la stratégie de base s'applique")
	}
	if !legacyAuditApplies([]appliedGPO{{gpo: legacy}, {gpo: force}}) {
		t.Error("forçage sans stratégie avancée : la stratégie de base s'applique")
	}
	if legacyAuditApplies([]appliedGPO{{gpo: legacy}, {gpo: advanced}}) {
		t.Error("avec stratégie avancée : la stratégie de base est ignorée")
	}
	if !legacyAuditApplies([]appliedGPO{{gpo: legacy}, {gpo: advanced}, {gpo: noForce}}) {
		t.Error("forçage désactivé : la stratégie de base s'applique")
	}
	s, ok := legacyAuditSetting([]appliedGPO{{gpo: legacy}}, auditCategoryOf["0cce9221-69ae-11d9-bed3-505054503030"])
	if !ok || s.value != 3 || !strings.Contains(s.origin, "GPO « Legacy » (stratégie d'audit de base)") {
		t.Errorf("services de certification : %+v %v", s, ok)
	}
	for _, r := range append(append([]auditRequirement{}, dcAuditRequirements...), caAuditRequirements...) {
		if auditCategoryOf[r.GUID] == "" {
			t.Errorf("%s : catégorie de base inconnue", r.Name)
		}
		if _, ok := auditWindowsDefaults[r.GUID]; !ok {
			t.Errorf("%s : défaut de Windows inconnu", r.Name)
		}
	}
}
