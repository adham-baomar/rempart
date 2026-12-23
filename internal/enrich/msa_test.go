// internal/enrich/msa_test.go
//
// Lecteurs des mots de passe de gMSA et dMSA (msDS-GroupMSAMembership) :
//   - gmsa_web$ : lisible par WEB01$ (serveur) et par Domain Computers (ouvert
//     à tous) ; refus explicite pour alice malgré Domain Users ;
//   - gmsa_t0$ : rangé sous l'UO Tier 0, lisible par alice (compte
//     utilisateur hors Tier 0) et par Domain Admins ;
//   - gmsa_da$ : membre de Domain Admins, lisible par Helpdesk : arête
//     ReadGMSAPassword et chemin direct vers le Tier 0 ;
//   - dmsa_app$ : descripteur illisible ; gmsa_none$ : sans attribut.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestManagedServiceAccounts(t *testing.T) {
	snap := testSnapshot(t)
	snap.Meta.Sources = []string{model.SourceLDAP, model.SourceLDAPMSA}
	sidWeb, sidHelp, sidDC := dom.WithRID(1300), dom.WithRID(3200), dom.WithRID(515)
	sidGWeb, sidGT0, sidGDA, sidDMSA, sidGNone := dom.WithRID(4000), dom.WithRID(4001), dom.WithRID(4002), dom.WithRID(4003), dom.WithRID(4004)
	t0 := "OU=T0,OU=ADMIN,DC=corp,DC=test"
	snap.Containers = &model.Containers{Items: []model.Container{
		{Object: model.Object{DN: "OU=ADMIN,DC=corp,DC=test", Name: "ADMIN", ObjectClass: []string{"organizationalUnit"}}},
		{Object: model.Object{DN: t0, Name: "T0", ObjectClass: []string{"organizationalUnit"}}},
	}}
	snap.Groups = append(snap.Groups, group("Helpdesk", sidHelp), group("Domain Computers", sidDC))
	snap.Computers = []model.Computer{{
		Principal: model.Principal{Object: model.Object{DN: "CN=WEB01,DC=corp,DC=test"}, SID: sidWeb, SAMAccountName: "WEB01$"},
		Account:   model.Account{PrimaryGroupID: 515, Enabled: true},
	}}
	read := func(sid winsec.SID) winsec.ACE { return allow(sid, winsec.DSGenericAll) }
	deny := winsec.ACE{Type: winsec.ACETypeAccessDenied, Mask: winsec.RightDSReadProperty, SID: sidAlice}
	msa := func(name string, sid winsec.SID, kind, parent string, membership []byte) model.User {
		u := user(name, sid, 515, true)
		u.DN = "CN=" + strings.TrimSuffix(name, "$") + "," + parent
		u.ManagedServiceAccount, u.GroupMSAMembership = kind, membership
		return u
	}
	msaCN := "CN=Managed Service Accounts,DC=corp,DC=test"
	snap.Users = append(snap.Users,
		msa("gmsa_web$", sidGWeb, "gmsa", msaCN, sd(t, sidBA, deny, read(sidWeb), read(sidDC))),
		msa("gmsa_t0$", sidGT0, "gmsa", t0, sd(t, sidBA, read(sidAlice), read(sidDA))),
		msa("gmsa_da$", sidGDA, "gmsa", msaCN, sd(t, sidBA, read(sidHelp))),
		msa("dmsa_app$", sidDMSA, "dmsa", msaCN, []byte{1, 2, 3}),
		msa("gmsa_none$", sidGNone, "gmsa", msaCN, nil),
		msa("smsa_old$", dom.WithRID(4005), "smsa", msaCN, nil),
	)
	for i := range snap.Groups {
		if snap.Groups[i].SID.Equal(sidDA) {
			snap.Groups[i].Members = append(snap.Groups[i].Members, "CN=gmsa_da,"+msaCN)
		}
	}

	r := Build(snap, collectNow)
	byName := map[string]ManagedServiceAccount{}
	for _, m := range r.ManagedServiceAccounts {
		byName[m.SAMAccountName] = m
	}
	if len(r.ManagedServiceAccounts) != 5 || r.Examined["managed_service_accounts"] != 5 {
		t.Fatalf("%d comptes (smsa exclu attendu) : %+v", len(r.ManagedServiceAccounts), r.ManagedServiceAccounts)
	}
	web := byName["gmsa_web$"]
	if !web.MembershipKnown || !slices.Equal(web.Readers, []string{"Domain Computers", "WEB01$"}) ||
		!slices.Equal(web.OpenReaders, []string{"Domain Computers"}) || !slices.Equal(web.OutsideTier0Readers, []string{"WEB01$"}) ||
		len(web.UserReaders) != 0 {
		t.Errorf("gmsa_web$ (alice refusée) : %+v", web)
	}
	t0m := byName["gmsa_t0$"]
	if t0m.Tier != Tier0 || t0m.Privileged || !slices.Equal(t0m.OutsideTier0Readers, []string{"alice"}) ||
		!slices.Equal(t0m.UserReaders, []string{"alice"}) || !slices.Equal(t0m.Readers, []string{"Domain Admins", "alice"}) {
		t.Errorf("gmsa_t0$ : %+v", t0m)
	}
	if da := byName["gmsa_da$"]; !da.Privileged || !slices.Equal(da.Readers, []string{"Helpdesk"}) {
		t.Errorf("gmsa_da$ : %+v", da)
	}
	if m := byName["dmsa_app$"]; m.MembershipKnown || m.MSAKind != "dmsa" || len(m.Readers) != 0 {
		t.Errorf("dmsa_app$ (illisible) : %+v", m)
	}
	if m := byName["gmsa_none$"]; m.MembershipKnown {
		t.Errorf("gmsa_none$ : %+v", m)
	}
	if !strings.Contains(strings.Join(r.Warnings, "\n"), "dmsa_app$ : msDS-GroupMSAMembership illisible") {
		t.Errorf("avertissement attendu : %v", r.Warnings)
	}
	if _, ok := r.Unavailable["managed_service_accounts"]; ok {
		t.Error("ldap_msa présente : collection disponible")
	}

	// Arêtes : lecteurs non privilégiés seulement (Domain Admins écarté).
	edges := map[string][]string{}
	for _, e := range r.ControlEdges {
		if slices.Contains(e.Rights, CtlReadGMSAPassword) {
			edges[e.Trustee.Name+">"+e.Target.Name] = e.Rights
		}
	}
	for _, want := range []string{"WEB01$>gmsa_web$", "Domain Computers>gmsa_web$", "alice>gmsa_t0$", "Helpdesk>gmsa_da$"} {
		if _, ok := edges[want]; !ok {
			t.Errorf("arête %s absente : %v", want, edges)
		}
	}
	if len(edges) != 4 {
		t.Errorf("arêtes ReadGMSAPassword : %v", edges)
	}
	found := false
	for _, p := range r.ControlPaths {
		if p.Name == "Helpdesk" && p.Target == "gmsa_da$" && p.Direct && slices.Equal(p.Rights, []string{CtlReadGMSAPassword}) {
			found = true
			if !strings.Contains(strings.Join(p.Steps, ";"), "Helpdesk : ReadGMSAPassword sur gmsa_da$") {
				t.Errorf("pas : %v", p.Steps)
			}
		}
	}
	if !found {
		t.Errorf("chemin Helpdesk -> gmsa_da$ absent : %+v", r.ControlPaths)
	}

	// Snapshot antérieur : collection déclarée indisponible.
	snap.Meta.Sources = []string{model.SourceLDAP}
	if why := Build(snap, collectNow).Unavailable["managed_service_accounts"]; !strings.Contains(why, "msDS-GroupMSAMembership") {
		t.Errorf("raison : %q", why)
	}
}

func TestWriteGMSAMembershipEdge(t *testing.T) {
	snap := testSnapshot(t)
	sidG := dom.WithRID(4100)
	u := user("gmsa_x$", sidG, 515, true)
	u.ManagedServiceAccount = "gmsa"
	u.SecurityDescriptor = sd(t, sidDA, allow(sidDA, winsec.DSGenericAll),
		allowObj(sidAlice, winsec.RightDSWriteProperty, winsec.AttrGroupMSAMembership))
	snap.Users = append(snap.Users, u)
	r := Build(snap, collectNow)
	for _, e := range r.ControlEdges {
		if e.Trustee.Name == "alice" && e.Target.Name == "gmsa_x$" {
			if !slices.Equal(e.Rights, []string{CtlWriteGMSAMembership}) {
				t.Errorf("droits : %v", e.Rights)
			}
			return
		}
	}
	t.Error("arête WriteGMSAMembership absente")
}
