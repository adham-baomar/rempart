// internal/enrich/tier1_test.go
//
// Modèle de tiering étendu au Tier 1, sur la structure de containers_test.go
// complétée d'une arborescence d'administration :
//
//	DC=corp,DC=test
//	├── OU=ADMIN
//	│   ├── OU=T0          SRV-T0 (serveur Tier 0 par son UO)
//	│   ├── OU=T2          Helpdesk T2 ; OU=COMPUTERS : SRV-WS (serveur rangé avec les postes)
//	│   └── OU=T1          Everyone : écriture de gPLink sur OU=GROUPS
//	│       ├── OU=SERVERS lien « T1 Servers Policy » ; contrôle total pour Helpdesk T2,
//	│       │              Helpdesk (qui atteint déjà le Tier 0) et GG-ADM-T1 (légitime) ; PAW-T1
//	│       └── OU=GROUPS  GG-ADM-T1 (membres : t1admin, rangé sous OU=T1, et alice)
//	├── OU=Corp / OU=Tier0 (containers_test.go : Helpdesk y atteint le Tier 0)
//	└── CN=Computers       SRV-APP (serveur hors tiering), CA01 (autorité de certification)
//
// « T1 Servers Policy » est modifiable par T1 GPO Writers ; chain peut ajouter
// des membres à Helpdesk T2.
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const (
	ouAdmin   = "OU=ADMIN," + base
	ouT0      = "OU=T0," + ouAdmin
	ouT1      = "OU=T1," + ouAdmin
	ouServers = "OU=SERVERS," + ouT1
	ouGroups  = "OU=GROUPS," + ouT1
	ouT2      = "OU=T2," + ouAdmin
	ouT2PC    = "OU=COMPUTERS," + ouT2
	gpoT1     = "CN={11111111-0000-0000-0000-000000000009}," + policies
)

func tier1Snapshot(t *testing.T) *model.Snapshot {
	t.Helper()
	snap := containerSnapshot(t)
	full := allow(sidDA, winsec.DSGenericAll)
	var (
		sidHelp     = dom.WithRID(3400) // Helpdesk (containers_test.go)
		sidHelpT2   = dom.WithRID(3500)
		sidChain    = dom.WithRID(3501)
		sidGPOW     = dom.WithRID(3502)
		sidAdmT1    = dom.WithRID(3503)
		sidT1Admin  = dom.WithRID(3504)
		sidEveryone = winsec.MustParseSIDString("S-1-1-0")
	)

	t1admin := user("t1admin", sidT1Admin, 513, true)
	t1admin.DN = "CN=t1admin,OU=USERS," + ouT1
	chain := user("chain", sidChain, 513, true)
	snap.Users = append(snap.Users, t1admin, chain)

	admT1 := group("GG-ADM-T1", sidAdmT1, t1admin.DN, dn("alice"))
	admT1.DN = "CN=GG-ADM-T1," + ouGroups
	helpT2 := group("Helpdesk T2", sidHelpT2)
	helpT2.DN = "CN=Helpdesk T2," + ouT2
	helpT2.SecurityDescriptor = sd(t, sidDA, full, allowObj(sidChain, winsec.RightDSWriteProperty, winsec.AttrMember))
	snap.Groups = append(snap.Groups, admT1, helpT2, group("T1 GPO Writers", sidGPOW))

	server := func(name, dnsHost, parent string, rid uint32) model.Computer {
		return model.Computer{
			Principal: model.Principal{Object: model.Object{DN: "CN=" + name + "," + parent, Name: name},
				SID: dom.WithRID(rid), SAMAccountName: name + "$"},
			Account:         model.Account{PrimaryGroupID: 515, Enabled: true},
			DNSHostName:     dnsHost,
			OperatingSystem: "Windows Server 2022 Standard",
		}
	}
	snap.Computers = append(snap.Computers,
		server("PAW-T1", "paw-t1.corp.test", ouServers, 3600),
		server("SRV-APP", "srv-app.corp.test", "CN=Computers,"+base, 3601),
		server("CA01", "ca01.corp.test", "CN=Computers,"+base, 3602), // hôte de CORP-CA (testSnapshot)
		server("SRV-T0", "srv-t0.corp.test", ouT0, 3603),
		server("SRV-WS", "srv-ws.corp.test", ouT2PC, 3605),
	)
	ws0 := snap.Computers[len(snap.Computers)-2] // SRV-T0, copié pour PC01
	ws := ws0
	ws.Name, ws.SAMAccountName, ws.DN, ws.OperatingSystem = "PC01", "PC01$", "CN=PC01,CN=Computers,"+base, "Windows 11 Entreprise"
	ws.SID = dom.WithRID(3604)
	snap.Computers = append(snap.Computers, ws)

	obj := func(dn, name string, desc []byte, classes ...string) model.Object {
		return model.Object{DN: dn, Name: name, ObjectClass: append([]string{"top"}, classes...), SecurityDescriptor: desc}
	}
	snap.Containers.Items = append(snap.Containers.Items,
		model.Container{Object: obj(ouAdmin, "ADMIN", sd(t, sidDA, full), "organizationalUnit")},
		model.Container{Object: obj(ouT0, "T0", sd(t, sidDA, full), "organizationalUnit")},
		model.Container{Object: obj(ouT1, "T1", sd(t, sidDA, full), "organizationalUnit")},
		model.Container{Object: obj(ouT2, "T2", sd(t, sidDA, full), "organizationalUnit")},
		model.Container{Object: obj(ouT2PC, "COMPUTERS", sd(t, sidDA, full), "organizationalUnit")},
		model.Container{Object: obj(ouServers, "SERVERS", sd(t, sidDA, full,
			allow(sidHelpT2, winsec.DSGenericAll), allow(sidHelp, winsec.DSGenericAll), allow(sidAdmT1, winsec.DSGenericAll)),
			"organizationalUnit"),
			GPLink: "[LDAP://" + strings.ToLower(gpoT1) + ";0]"},
		model.Container{Object: obj(ouGroups, "GROUPS", sd(t, sidDA, full,
			allowObj(sidEveryone, winsec.RightDSWriteProperty, winsec.AttrGPLink)), "organizationalUnit")},
	)
	snap.Containers.GPOs = append(snap.Containers.GPOs, model.GPO{
		Object:      obj(gpoT1, "{9}", sd(t, sidDA, full, allow(sidGPOW, winsec.RightDSWriteProperty)), "groupPolicyContainer"),
		DisplayName: "T1 Servers Policy",
	})
	return snap
}

func TestTieringDetection(t *testing.T) {
	r := Build(tier1Snapshot(t), collectNow)
	tg := r.Tiering
	if !tg.Tier1Available() || len(tg.Tier1OUs) != 1 {
		t.Fatalf("Tier 1 : %+v", tg)
	}
	o := tg.Tier1OUs[0]
	if o.DN != ouT1 || o.Source != "auto" || o.OUs != 3 || o.Computers != 1 || o.Users != 1 || o.Groups != 1 ||
		!slices.Equal(o.GPOs, []string{"T1 Servers Policy"}) {
		t.Errorf("UO Tier 1 : %+v", o)
	}
	// OU=T0 (ADMIN) et OU=Tier0 (Corp, containers_test.go).
	var t0 []string
	for _, o := range tg.Tier0OUs {
		t0 = append(t0, o.DN)
	}
	if !slices.Equal(t0, []string{ouT0, ouTier0}) {
		t.Errorf("UO Tier 0 : %v", t0)
	}
	if len(tg.Tier2OUs) != 1 || tg.Tier2OUs[0].DN != ouT2 || tg.Tier2OUs[0].OUs != 2 || tg.Tier2OUs[0].Groups != 1 ||
		tg.Tier2OUs[0].Computers != 1 {
		t.Errorf("UO Tier 2 : %+v", tg.Tier2OUs)
	}
	if !slices.Equal(tg.Tier0Hosts, []string{"CA01$"}) {
		t.Errorf("hôtes Tier 0 : %v", tg.Tier0Hosts)
	}

	tiers := map[string]string{}
	for _, c := range r.Computers {
		tiers[c.SAMAccountName] = c.Tier
	}
	for _, u := range r.Users {
		tiers[u.SAMAccountName] = u.Tier
	}
	for _, g := range r.Groups {
		tiers[g.SAMAccountName] = g.Tier
	}
	for name, want := range map[string]string{
		"PAW-T1$": Tier1, "SRV-APP$": TierNone, "CA01$": Tier0, "SRV-T0$": Tier0,
		"t1admin": Tier1, "t0admin": Tier0, "alice": TierNone, "Administrator": Tier0,
		"GG-ADM-T1": Tier1, "Domain Admins": Tier0, "Helpdesk T2": Tier2, "SRV-WS$": Tier2,
	} {
		if tiers[name] != want {
			t.Errorf("%s : tier %q, attendu %q", name, tiers[name], want)
		}
	}

	var servers []string
	reasons := map[string]string{}
	for _, s := range r.MemberServers {
		servers = append(servers, s.SAMAccountName)
		reasons[s.SAMAccountName] = s.TierReason
	}
	if !slices.Equal(servers, []string{"CA01$", "PAW-T1$", "SRV-APP$", "SRV-T0$", "SRV-WS$"}) {
		t.Errorf("serveurs membres : %v", servers)
	}
	if reasons["CA01$"] != "serveur d'autorité de certification" || reasons["SRV-APP$"] != "hors des UO de tiering" ||
		reasons["PAW-T1$"] != "rangé sous "+ouT1 || reasons["SRV-WS$"] != "rangé dans le Tier 2 (postes de travail) sous "+ouT2 {
		t.Errorf("raisons : %v", reasons)
	}
	if _, ok := r.Unavailable["tier1_paths"]; ok || r.Unavailable["member_servers"] != "" {
		t.Errorf("collections indisponibles : %v", r.Unavailable)
	}
}

func TestTier1Paths(t *testing.T) {
	r := Build(tier1Snapshot(t), collectNow)
	paths := map[string]ControlPath{}
	for _, p := range r.Tier1Paths {
		if _, dup := paths[p.Name]; dup {
			t.Errorf("%s rapporté deux fois", p.Name)
		}
		paths[p.Name] = p
	}
	var names []string
	for n := range paths {
		names = append(names, n)
	}
	slices.Sort(names)
	// Exclus : Helpdesk (atteint déjà le Tier 0), GG-ADM-T1 et t1admin
	// (Tier 1), GPO Editors (atteint le Tier 0 par les autres GPO).
	if want := []string{"Everyone", "Helpdesk T2", "T1 GPO Writers", "alice", "chain"}; !slices.Equal(names, want) {
		t.Fatalf("sources : %v, attendues %v", names, want)
	}
	if p := paths["Helpdesk T2"]; !p.Direct || p.Length != 1 || p.Target != "OU=SERVERS" || p.TargetKind != KindOU ||
		p.FirstTargetDN != ouServers || p.Privileged || p.TargetTier != 1 {
		t.Errorf("Helpdesk T2 : %+v", p)
	}
	if p := paths["chain"]; p.Direct || p.Length != 2 ||
		!slices.Equal(p.Steps, []string{"chain : AddMember sur Helpdesk T2", "Helpdesk T2 : GenericAll sur OU=SERVERS"}) {
		t.Errorf("chain : %+v", p)
	}
	if p := paths["alice"]; p.Direct || p.Length != 1 || p.Target != "GG-ADM-T1" ||
		!slices.Equal(p.Steps, []string{"alice est membre de GG-ADM-T1"}) {
		t.Errorf("alice : %+v", p)
	}
	if p := paths["T1 GPO Writers"]; !p.Direct || p.Target != "T1 Servers Policy" || p.TargetKind != KindGPO {
		t.Errorf("T1 GPO Writers : %+v", p)
	}
	if p := paths["Everyone"]; !p.OpenToAll || !p.Direct || p.TargetKind != KindGPLink ||
		!slices.Equal(p.LastRights, []string{CtlWriteGPLink}) {
		t.Errorf("Everyone : %+v", p)
	}
	// Les chemins vers le Tier 0 sont inchangés : Helpdesk y figure toujours.
	found := false
	for _, p := range r.ControlPaths {
		found = found || p.Name == "Helpdesk"
		if p.TargetTier != 0 || !p.Privileged {
			t.Errorf("chemin Tier 0 mal marqué : %+v", p)
		}
	}
	if !found {
		t.Error("chemin Tier 0 de Helpdesk absent")
	}
}

func TestTieringOptions(t *testing.T) {
	snap := tier1Snapshot(t)
	// UO imposée : seule OU=SERVERS est Tier 1 ; GG-ADM-T1 n'en fait plus partie.
	r := BuildWith(snap, collectNow, Options{Tier1OUs: []string{strings.ToLower(ouServers)}})
	if len(r.Tiering.Tier1OUs) != 1 || r.Tiering.Tier1OUs[0].DN != ouServers || r.Tiering.Tier1OUs[0].Source != "option" {
		t.Fatalf("UO imposée : %+v", r.Tiering.Tier1OUs)
	}
	for _, p := range r.Tier1Paths {
		if p.Name == "GG-ADM-T1" {
			return
		}
	}
	t.Error("GG-ADM-T1 hors Tier 1 : son contrôle total sur OU=SERVERS doit être rapporté")
}

func TestTieringUnavailable(t *testing.T) {
	// UO imposée introuvable.
	r := BuildWith(tier1Snapshot(t), collectNow, Options{Tier1OUs: []string{"OU=Absente," + base}})
	if r.Tiering.Tier1Available() || len(r.Tier1Paths) != 0 || r.Unavailable["tier1_paths"] == "" ||
		r.Unavailable["member_servers"] == "" || len(r.Warnings) == 0 || !strings.Contains(r.Warnings[len(r.Warnings)-1], "introuvable") {
		t.Errorf("UO absente : %+v / %v / %v", r.Tiering, r.Unavailable, r.Warnings)
	}
	// Pas d'UO Tier 1 : détection automatique sans résultat.
	r = Build(containerSnapshot(t), collectNow)
	if !strings.Contains(r.Unavailable["tier1_paths"], "aucune UO Tier 1") {
		t.Errorf("sans UO T1 : %v", r.Unavailable)
	}
	// UO non collectées.
	snap := tier1Snapshot(t)
	snap.Containers = nil
	r = Build(snap, collectNow)
	if !strings.Contains(r.Unavailable["member_servers"], "UO non collectées") {
		t.Errorf("sans UO : %v", r.Unavailable)
	}
}

func TestTierOUName(t *testing.T) {
	for name, want := range map[string]string{
		"T1": "1", "t1": "1", "Tier 1": "1", "TIER1": "1", "Tier-1": "1", "Tier_1": "1", "T0": "0", "Tier 0": "0",
		"T2": "2", "Tier 2": "2", "T3": "", "Tier 10": "", "T1-Servers": "", "AT1": "",
	} {
		m := tierOUName.FindStringSubmatch(name)
		got := ""
		if m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q : %q, attendu %q", name, got, want)
		}
	}
}
