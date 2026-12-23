// internal/enrich/tier2_test.go
//
// Chemins vers le Tier 2 et inventaire des délégations :
//   - Helpdesk (hors tiering) : contrôle total sur PC01$ (poste Tier 2) et
//     réinitialisation des mots de passe héritable depuis la racine du domaine ;
//   - bob (hors tiering) : membre direct de GG-ADM-T2 ;
//   - jdoe (compte utilisateur hors tiering) : contrôle total explicite sur
//     l'UO T2 ;
//   - alice : contrôle total sur PC01$ et sur adm-t1 (Tier 1) : exclue des
//     chemins du Tier 2 (relève du Tier 1) ;
//   - tech2 (rangé dans le Tier 2) : membre de GG-ADM-T2, pas rapporté ;
//   - Cert Publishers : écriture héritée par défaut, ignorée.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestTier2PathsAndDelegations(t *testing.T) {
	snap := testSnapshot(t)
	admin := "OU=ADMIN,DC=corp,DC=test"
	snap.Domain.DN = "DC=corp,DC=test"
	ou := func(dn string, desc []byte) model.Container {
		return model.Container{Object: model.Object{DN: dn, Name: strings.TrimPrefix(strings.Split(dn, ",")[0], "OU="),
			ObjectClass: []string{"organizationalUnit"}, SecurityDescriptor: desc}}
	}
	sidHelp, sidT2, sidBob, sidJdoe, sidTech, sidAdmT1, sidPC := dom.WithRID(3400), dom.WithRID(3401), dom.WithRID(3402),
		dom.WithRID(3403), dom.WithRID(3404), dom.WithRID(3405), dom.WithRID(3406)
	sidCertPub := dom.WithRID(517)
	full := allow(sidDA, winsec.DSGenericAll)
	inherit := func(a winsec.ACE) winsec.ACE { a.Flags |= winsec.ACEFlagContainerInherit; return a }

	resetUsers := winsec.ACE{Type: winsec.ACETypeAccessAllowedObject, Flags: winsec.ACEFlagContainerInherit | winsec.ACEFlagInheritOnly,
		Mask: winsec.RightDSControlAccess, SID: sidHelp,
		ObjectFlags: winsec.ACEObjectTypePresent | winsec.ACEInheritedObjectTypePresent,
		ObjectType:  winsec.RightUserForceChangePassword, InheritedObjectType: winsec.ClassUser}
	certPub := inherit(allowObj(sidCertPub, winsec.RightDSWriteProperty, winsec.MustParseGUID("bf967966-0de6-11d0-a285-00aa003049e2")))
	snap.Domain.SecurityDescriptor = sd(t, sidDA, full, resetUsers, certPub)
	sidGPCO, sidDNS := dom.WithRID(520), dom.WithRID(3407)
	applyGPO := allowObj(winsec.MustParseSIDString("S-1-5-11"), winsec.RightDSControlAccess, winsec.MustParseGUID("edacfd8f-ffb3-11d1-b41d-00a0c968f939"))
	dnsC := model.Container{Object: model.Object{DN: "CN=MicrosoftDNS,CN=System,DC=corp,DC=test", Name: "MicrosoftDNS",
		ObjectClass: []string{"container"}, SecurityDescriptor: sd(t, sidDA, full, allow(sidDNS, winsec.DSGenericAll))}}
	policies := model.Container{Object: model.Object{DN: "CN=Policies,CN=System,DC=corp,DC=test", Name: "Policies",
		ObjectClass: []string{"container"}, SecurityDescriptor: sd(t, sidDA, full, allow(sidGPCO, winsec.RightDSCreateChild))}}
	snap.Containers = &model.Containers{Items: []model.Container{
		ou(admin, sd(t, sidDA, full, applyGPO)), ou("OU=T0,"+admin, nil), ou("OU=T1,"+admin, nil),
		ou("OU=T2,"+admin, sd(t, sidDA, full, inherit(allow(sidJdoe, winsec.DSGenericAll)))),
		ou("OU=COMPUTERS,OU=T2,"+admin, sd(t, sidDA, full)), dnsC, policies,
	}}

	u := func(name string, sid winsec.SID, parent string) model.User {
		x := user(name, sid, 513, true)
		x.DN = "CN=" + name + "," + parent
		return x
	}
	admT1 := u("adm-t1", sidAdmT1, "OU=T1,"+admin)
	admT1.SecurityDescriptor = sd(t, sidDA, full, allow(sidAlice, winsec.DSGenericAll))
	snap.Users = append(snap.Users, u("bob", sidBob, "CN=Users,DC=corp,DC=test"), u("jdoe", sidJdoe, "CN=Users,DC=corp,DC=test"),
		u("tech2", sidTech, "OU=T2,"+admin), admT1)
	gT2 := group("GG-ADM-T2", sidT2, "CN=bob,CN=Users,DC=corp,DC=test", "CN=tech2,OU=T2,"+admin)
	gT2.DN = "CN=GG-ADM-T2,OU=T2," + admin
	snap.Groups = append(snap.Groups, group("Helpdesk", sidHelp), gT2, group("Cert Publishers", sidCertPub),
		group("Group Policy Creator Owners", sidGPCO), group("DnsAdmins", sidDNS))
	snap.Computers = []model.Computer{{
		Principal: model.Principal{Object: model.Object{DN: "CN=PC01,OU=COMPUTERS,OU=T2," + admin,
			SecurityDescriptor: sd(t, sidDA, full, allow(sidHelp, winsec.DSGenericAll), allow(sidAlice, winsec.DSGenericAll))},
			SID: sidPC, SAMAccountName: "PC01$"},
		Account: model.Account{PrimaryGroupID: 515, Enabled: true}, OperatingSystem: "Windows 11 Entreprise",
	}}

	r := Build(snap, collectNow)
	if why := r.Unavailable["tier2_paths"]; why != "" {
		t.Fatalf("tier2_paths indisponible : %s", why)
	}
	got := map[string]ControlPath{}
	for _, p := range r.Tier2Paths {
		got[p.Name] = p
	}
	for _, want := range []string{"Helpdesk", "bob", "jdoe"} {
		if p, ok := got[want]; !ok || p.TargetTier != 2 {
			t.Errorf("chemin de %s absent : %+v", want, r.Tier2Paths)
		}
	}
	if p := got["Helpdesk"]; !p.Direct || p.Target != "PC01$" {
		t.Errorf("Helpdesk : %+v", p)
	}
	for _, no := range []string{"alice", "tech2", "Domain Admins"} {
		if _, ok := got[no]; ok {
			t.Errorf("%s ne doit pas figurer : %+v", no, got[no])
		}
	}

	dg := map[string]Delegation{}
	for _, d := range r.Delegations {
		dg[d.Name] = d
	}
	help := dg["corp.test / Helpdesk"]
	if !help.ResetPassword || !help.Broad || help.ContainerKind != KindDomain ||
		!slices.Equal(help.Rights, []string{"réinitialisation du mot de passe (sur user)"}) || !slices.Equal(help.AppliesTo, []string{"user"}) {
		t.Errorf("délégation Helpdesk : %+v", help)
	}
	jd := dg["OU=T2 / jdoe"]
	if jd.TrusteeKind != AccountUser || !jd.FullControl || jd.ContainerTier != Tier2 || jd.Broad || !jd.ResetPassword {
		t.Errorf("délégation jdoe : %+v", jd)
	}
	for name := range dg {
		if strings.Contains(name, "Cert Publishers") || strings.Contains(name, "Domain Admins") ||
			strings.Contains(name, "Creator Owners") || strings.Contains(name, "DnsAdmins") || strings.HasPrefix(name, "OU=ADMIN /") {
			t.Errorf("délégation par défaut ou privilégiée rapportée : %s", name)
		}
	}
	if len(dg) != 2 {
		t.Errorf("délégations attendues : Helpdesk et jdoe seulement : %+v", dg)
	}
	if r.Examined["delegations"] != 6 {
		t.Errorf("objets examinés : %d", r.Examined["delegations"])
	}

	// Sans UO Tier 2 : indisponible.
	snap.Containers.Items = slices.Delete(snap.Containers.Items, 3, 5)
	if why := Build(snap, collectNow).Unavailable["tier2_paths"]; !strings.Contains(why, "aucune UO Tier 2") {
		t.Errorf("raison : %q", why)
	}
}
