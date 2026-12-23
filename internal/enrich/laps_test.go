// internal/enrich/laps_test.go
//
// Lecteurs des mots de passe LAPS :
//   - PC-T201$ (Windows LAPS, UO Tier 2) : Helpdesk (hors tiering) lit
//     msLAPS-Password ; GG-ADM-T2 (Tier 2) lit msLAPS-Password et
//     msLAPS-EncryptedPassword par un jeu de propriétés ; Domain Users a
//     « tous les droits étendus » et la lecture de toutes les propriétés ;
//   - SRV-T0$ (LAPS historique, UO Tier 0) : GG-ADM-T1 lit ms-Mcs-AdmPwd,
//     Domain Admins a le contrôle total (lecteur privilégié, sans arête),
//     alice n'a que ReadProperty (attribut confidentiel : refusé) ;
//   - NOLAPS$ : pas de LAPS, absent de la collection.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestLAPSReaders(t *testing.T) {
	snap := testSnapshot(t)
	snap.Meta.Sources = []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPSchema}
	gLegacy := winsec.MustParseGUID("11111111-0000-0000-0000-000000000001")
	gPwd := winsec.MustParseGUID("11111111-0000-0000-0000-000000000002")
	gEnc := winsec.MustParseGUID("11111111-0000-0000-0000-000000000003")
	gSet := winsec.MustParseGUID("11111111-0000-0000-0000-0000000000ff")
	conf := model.SearchFlagConfidential
	snap.Schema = &model.Schema{Attributes: []model.SchemaAttribute{
		{Name: "ms-Mcs-AdmPwd", SchemaIDGUID: gLegacy, SearchFlags: conf},
		{Name: "msLAPS-Password", SchemaIDGUID: gPwd, SearchFlags: conf},
		{Name: "msLAPS-EncryptedPassword", SchemaIDGUID: gEnc, SearchFlags: conf, PropertySet: gSet},
	}}
	ou := func(dn string) model.Container {
		return model.Container{Object: model.Object{DN: dn, Name: strings.TrimPrefix(strings.Split(dn, ",")[0], "OU="), ObjectClass: []string{"organizationalUnit"}}}
	}
	admin := "OU=ADMIN,DC=corp,DC=test"
	snap.Containers = &model.Containers{Items: []model.Container{ou(admin), ou("OU=T0," + admin), ou("OU=T1," + admin), ou("OU=T2," + admin)}}
	sidHelp, sidT1, sidT2 := dom.WithRID(3300), dom.WithRID(3301), dom.WithRID(3302)
	gT1, gT2 := group("GG-ADM-T1", sidT1), group("GG-ADM-T2", sidT2)
	gT1.DN, gT2.DN = "CN=GG-ADM-T1,OU=T1,"+admin, "CN=GG-ADM-T2,OU=T2,"+admin
	snap.Groups = append(snap.Groups, group("Helpdesk", sidHelp), gT1, gT2)

	rpcr := winsec.RightDSReadProperty | winsec.RightDSControlAccess
	pc := model.Computer{
		Principal: model.Principal{Object: model.Object{DN: "CN=PC-T201,OU=T2," + admin, SecurityDescriptor: sd(t, sidDA,
			allow(sidDA, winsec.DSGenericAll),
			allowObj(sidHelp, rpcr, gPwd),
			allowObj(sidT2, rpcr, gPwd), allowObj(sidT2, rpcr, gSet),
			allow(sidDU, winsec.RightDSControlAccess|winsec.RightDSReadProperty))},
			SID: dom.WithRID(5000), SAMAccountName: "PC-T201$"},
		Account: model.Account{PrimaryGroupID: 515, Enabled: true}, OperatingSystem: "Windows 11 Professionnel", LAPSKind: "windows",
	}
	srv := model.Computer{
		Principal: model.Principal{Object: model.Object{DN: "CN=SRV-T0,OU=T0," + admin, SecurityDescriptor: sd(t, sidDA,
			allow(sidDA, winsec.DSGenericAll), allowObj(sidT1, rpcr, gLegacy),
			allowObj(sidAlice, winsec.RightDSReadProperty, gLegacy))},
			SID: dom.WithRID(5001), SAMAccountName: "SRV-T0$"},
		Account: model.Account{PrimaryGroupID: 515, Enabled: true}, OperatingSystem: "Windows Server 2022", LAPSKind: "legacy",
	}
	nolaps := model.Computer{
		Principal: model.Principal{Object: model.Object{DN: "CN=NOLAPS,DC=corp,DC=test", SecurityDescriptor: sd(t, sidDA, allow(sidHelp, winsec.DSGenericAll))},
			SID: dom.WithRID(5002), SAMAccountName: "NOLAPS$"},
		Account: model.Account{PrimaryGroupID: 515, Enabled: true},
	}
	snap.Computers = []model.Computer{pc, srv, nolaps}

	r := Build(snap, collectNow)
	if len(r.LAPSReaders) != 2 || r.Examined["laps_readers"] != 2 {
		t.Fatalf("collection : %+v", r.LAPSReaders)
	}
	byName := map[string]LAPSComputer{}
	for _, l := range r.LAPSReaders {
		byName[l.SAMAccountName] = l
	}
	p := byName["PC-T201$"]
	if !p.ACLRead || p.Tier != Tier2 || p.Role != RoleWorkstation ||
		!slices.Equal(p.Readers, []string{"Domain Admins", "Domain Users", "GG-ADM-T2", "Helpdesk"}) ||
		!slices.Equal(p.OpenReaders, []string{"Domain Users"}) ||
		!slices.Equal(p.OutsideTier0Readers, []string{"GG-ADM-T2", "Helpdesk"}) ||
		!slices.Equal(p.UntieredReaders, []string{"Helpdesk"}) {
		t.Errorf("PC-T201$ : %+v", p)
	}
	for _, rd := range p.ReaderDetails {
		if rd.Name == "GG-ADM-T2" && !slices.Equal(rd.Attributes, []string{"msLAPS-Password", "msLAPS-EncryptedPassword"}) {
			t.Errorf("GG-ADM-T2 (jeu de propriétés) : %v", rd.Attributes)
		}
		if rd.Name == "Helpdesk" && !slices.Equal(rd.Attributes, []string{"msLAPS-Password"}) {
			t.Errorf("Helpdesk : %v", rd.Attributes)
		}
	}
	s := byName["SRV-T0$"]
	if s.Tier != Tier0 || s.Privileged || !slices.Equal(s.OutsideTier0Readers, []string{"GG-ADM-T1"}) ||
		!slices.Equal(s.Readers, []string{"Domain Admins", "GG-ADM-T1"}) {
		t.Errorf("SRV-T0$ : %+v", s)
	}

	edges := map[string]bool{}
	for _, e := range r.ControlEdges {
		if slices.Contains(e.Rights, CtlReadLAPSPassword) {
			edges[e.Trustee.Name+">"+e.Target.Name] = true
		}
	}
	want := map[string]bool{"Helpdesk>PC-T201$": true, "GG-ADM-T2>PC-T201$": true, "Domain Users>PC-T201$": true, "GG-ADM-T1>SRV-T0$": true}
	if len(edges) != len(want) {
		t.Errorf("arêtes ReadLAPSPassword : %v", edges)
	}
	for k := range want {
		if !edges[k] {
			t.Errorf("arête %s absente : %v", k, edges)
		}
	}

	// Sans schéma : collection indisponible, aucun lecteur calculé.
	snap.Schema = nil
	snap.Meta.Sources = []string{model.SourceLDAP, model.SourceLDAPSD}
	r = Build(snap, collectNow)
	if !strings.Contains(r.Unavailable["laps_readers"], "schéma") || byNameACL(r.LAPSReaders) {
		t.Errorf("sans schéma : %q %+v", r.Unavailable["laps_readers"], r.LAPSReaders)
	}
}

func byNameACL(ls []LAPSComputer) bool {
	for _, l := range ls {
		if l.ACLRead {
			return true
		}
	}
	return false
}
