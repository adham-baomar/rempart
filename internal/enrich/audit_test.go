package enrich

import (
	"strings"
	"testing"

	"github.com/adham75/rempart/internal/model"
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
	if !strings.Contains(joined, "Gestion des groupes de sécurité : exigé réussite, effectif aucun audit (aucune GPO ne la définit)") {
		t.Errorf("sous-catégorie non définie : %s", joined)
	}
	c := by["AUDCA$/ca"]
	if c.Evaluated || len(c.Missing) != len(caAuditRequirements) {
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
