// internal/enrich/hops_test.go
//
// Chemins d'attaque multi-sauts : RBCD, délégation contrainte, délégation non
// contrainte avec coercition, AD CS, et conditions (arêtes conditionnelles).
package enrich

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func attackSnapshot(t *testing.T) *model.Snapshot {
	snap := testSnapshot(t)
	sidDC, sidWeb, sidApp, sidSrv := dom.WithRID(1000), dom.WithRID(1300), dom.WithRID(1301), dom.WithRID(1302)
	snap.Computers = []model.Computer{
		{
			Principal:   model.Principal{Object: model.Object{DN: "CN=DC01"}, SID: sidDC, SAMAccountName: "DC01$"},
			Account:     model.Account{UserAccountControl: model.UACServerTrustAccount, PrimaryGroupID: 516, Enabled: true},
			DNSHostName: "dc01.corp.test",
		},
		{ // WEB01 : RBCD accordé à svc_pki ; membre de IT (voir plus bas)
			Principal:   model.Principal{Object: model.Object{DN: "CN=WEB01"}, SID: sidWeb, SAMAccountName: "WEB01$"},
			Account:     model.Account{PrimaryGroupID: 515, Enabled: true},
			DNSHostName: "web01.corp.test",
		},
		{ // APP01 : délégation non contrainte
			Principal:   model.Principal{Object: model.Object{DN: "CN=APP01"}, SID: sidApp, SAMAccountName: "APP01$"},
			Account:     model.Account{UserAccountControl: model.UACTrustedForDelegation, PrimaryGroupID: 515, Enabled: true},
			DNSHostName: "app01.corp.test",
		},
		{ // SRV01 : cible d'une délégation contrainte vers cifs
			Principal:   model.Principal{Object: model.Object{DN: "CN=SRV01"}, SID: sidSrv, SAMAccountName: "SRV01$"},
			Account:     model.Account{PrimaryGroupID: 515, Enabled: true},
			DNSHostName: "srv01.corp.test",
		},
	}
	return snap
}

func findPath(r *Result, name string) *ControlPath {
	for i := range r.AttackPaths {
		if r.AttackPaths[i].Name == name {
			return &r.AttackPaths[i]
		}
	}
	return nil
}

// RBCD sur un DC : le principal listé atteint le Tier 0 en un pas certain.
func TestAttackPathRBCDToDC(t *testing.T) {
	snap := attackSnapshot(t)
	snap.Computers[0].AllowedToActOnBehalf = sd(t, sidDA, allow(sidSvc, winsec.DSGenericAll))
	r := Build(snap, collectNow)
	p := findPath(r, "svc_pki")
	if p == nil || p.Length != 1 || !p.ViaKerberos || p.ViaADCS || p.Conditional || p.Target != "DC01$" ||
		!slices.Equal(p.Techniques, []string{TechRBCD}) || p.Chain[0].Tech != TechRBCD {
		t.Fatalf("svc_pki : %+v", p)
	}
	if !strings.Contains(p.Steps[0], "svc_pki : RBCD (S4U2Proxy) sur DC01$") {
		t.Errorf("pas : %v", p.Steps)
	}
	// control_paths n'est pas modifié par les nouvelles arêtes.
	for _, c := range r.ControlPaths {
		if len(c.Techniques) > 0 {
			t.Errorf("control_paths contient une technique hors ACL : %+v", c)
		}
	}
}

// Délégation contrainte : avec transition de protocole le pas est certain, sans
// elle il est conditionnel. Un SPN vers un hôte ordinaire ne mène nulle part.
func TestAttackPathConstrained(t *testing.T) {
	snap := attackSnapshot(t)
	snap.Users[0].AllowedToDelegateTo = []string{"ldap/dc01.corp.test"} // alice, sans transition
	snap.Users[2].AllowedToDelegateTo = []string{"ldap/DC01:389"}       // svc_pki, avec transition
	snap.Users[2].UserAccountControl = model.UACTrustedToAuthForDelegation
	r := Build(snap, collectNow)
	if p := findPath(r, "svc_pki"); p == nil || p.Conditional || p.Length != 1 || !slices.Equal(p.Techniques, []string{TechConstrained}) {
		t.Errorf("svc_pki : %+v", p)
	}
	p := findPath(r, "alice")
	if p == nil || !p.Conditional || len(p.ConditionalNotes) != 1 || !strings.Contains(p.Steps[0], "[conditionnel]") {
		t.Errorf("alice : %+v", p)
	}
	// Vers un hôte ordinaire : pas de chemin.
	snap = attackSnapshot(t)
	snap.Users[2].AllowedToDelegateTo = []string{"cifs/srv01.corp.test"}
	if p := findPath(Build(snap, collectNow), "svc_pki"); p != nil && slices.Contains(p.Techniques, TechConstrained) {
		t.Errorf("hôte ordinaire : %+v", p)
	}
}

// Délégation non contrainte : conditionnelle sans coercition mesurée, certaine
// quand une interface de coercition est exposée sur un DC.
func TestAttackPathUnconstrained(t *testing.T) {
	snap := attackSnapshot(t)
	r := Build(snap, collectNow)
	p := findPath(r, "APP01$")
	if p == nil || !p.Conditional || !strings.Contains(p.ConditionalNotes[0], "non testée") {
		t.Fatalf("sans sonde : %+v", p)
	}
	// Avec une sonde de coercition positive sur DC01.
	hops := r.Directory.HopEdges(snap, r.Templates, r.Authorities,
		[]DCHardening{{Name: "DC01$", CoercionProbed: true, CoercionExposed: []string{"MS-EFSR (\\pipe\\lsarpc)"}}}, nil)
	paths := r.Directory.AttackPaths(r.ControlEdges, hops)
	var got *ControlPath
	for i := range paths {
		if paths[i].Name == "APP01$" {
			got = &paths[i]
		}
	}
	if got == nil || got.Conditional || got.Length != 1 || !slices.Equal(got.Techniques, []string{TechUnconstrained}) {
		t.Errorf("sonde positive : %+v", got)
	}
	// Sonde négative : toujours conditionnel, avec une autre note.
	hops = r.Directory.HopEdges(snap, r.Templates, r.Authorities, []DCHardening{{Name: "DC01$", CoercionProbed: true}}, nil)
	for _, p := range r.Directory.AttackPaths(r.ControlEdges, hops) {
		if p.Name == "APP01$" && (!p.Conditional || !strings.Contains(p.ConditionalNotes[0], "aucune interface")) {
			t.Errorf("sonde négative : %+v", p)
		}
	}
}

// AD CS : ESC1 (Domain Users inscrit sur ESC1Direct) donne un chemin ouvert à
// tous ; un chemin multi-sauts passe par l'appartenance à All Staff.
func TestAttackPathADCS(t *testing.T) {
	r := Build(testSnapshot(t), collectNow)
	var open, staff *ControlPath
	for i := range r.AttackPaths {
		switch r.AttackPaths[i].Name {
		case "Domain Users":
			open = &r.AttackPaths[i]
		case "All Staff":
			staff = &r.AttackPaths[i]
		}
	}
	if open == nil || !open.ViaADCS || open.ViaKerberos || open.Conditional || !open.OpenToAll || open.Target != "corp.test" ||
		!strings.Contains(open.Steps[0], "ESC1 (modèle ESC1Direct)") {
		t.Fatalf("Domain Users : %+v", open)
	}
	if staff == nil || !staff.ViaADCS || staff.Length != 1 {
		t.Errorf("All Staff : %+v", staff)
	}
	// Les membres d'un groupe ne sont pas répétés : alice atteint le Tier 0
	// par Domain Users, qui est déjà rapporté.
	if findPath(r, "alice") != nil {
		t.Error("alice ne devrait pas être une source (membre de groupes rapportés)")
	}
}

// Une autorité absente de NTAuthCertificates rend les arêtes AD CS conditionnelles.
func TestAttackPathADCSNotInNTAuth(t *testing.T) {
	snap := testSnapshot(t)
	snap.ADCS.NTAuth = &model.CAObject{}
	r := Build(snap, collectNow)
	p := findPath(r, "Domain Users")
	if p == nil || !p.Conditional || !strings.Contains(p.ConditionalNotes[0], "NTAuthCertificates") {
		t.Errorf("hors NTAuth : %+v", p)
	}
}

// Sans arête hors ACL, aucun chemin multi-sauts et la liste n'est pas nil.
func TestAttackPathsEmpty(t *testing.T) {
	snap := testSnapshot(t)
	snap.ADCS = nil
	r := Build(snap, collectNow)
	if r.AttackPaths == nil || len(r.AttackPaths) != 0 || len(r.HopEdges) != 0 {
		t.Errorf("chemins %v, arêtes %v", r.AttackPaths, r.HopEdges)
	}
}

// Les arêtes AD CS se combinent aux appartenances et aux ACL : Ops peut ajouter
// des membres à PKI Operators, inscrit sur le modèle publié ESC1 « Restricted » :
// chemin de 2 pas dont le second est AD CS.
func TestAttackPathMixedChain(t *testing.T) {
	snap := testSnapshot(t)
	sidOps := dom.WithRID(3300)
	snap.Groups = append(snap.Groups, group("Ops", sidOps, dn("alice")))
	full := allow(sidDA, winsec.DSGenericAll)
	for i := range snap.Groups {
		if snap.Groups[i].SID.Equal(sidPKIOps) {
			snap.Groups[i].SecurityDescriptor = sd(t, sidDA, full, allowObj(sidOps, winsec.RightDSWriteProperty, winsec.AttrMember))
		}
	}
	r := Build(snap, collectNow)
	p := findPath(r, "Ops")
	if p == nil || p.Length != 2 || p.Direct || !p.ViaADCS || p.Conditional || p.Target != "corp.test" ||
		len(p.Chain) != 2 || p.Chain[0].Via != "AddMember" || p.Chain[1].Tech != TechADCS {
		t.Fatalf("Ops : %+v", p)
	}
}

// Montée en charge : 60 000 utilisateurs, 20 000 ordinateurs, 3 000 groupes
// imbriqués, délégations et RBCD sur 2 % des comptes. Le calcul des chemins
// reste linéaire (un parcours en largeur par passe) ; le test échoue si la
// construction complète dépasse un seuil large, pour détecter une régression
// quadratique.
func TestAttackPathsScale(t *testing.T) {
	if testing.Short() {
		t.Skip("test de charge")
	}
	snap := attackSnapshot(t)
	const users, comps, groups = 60000, 20000, 3000
	gsid := func(i int) winsec.SID { return dom.WithRID(uint32(20000 + i)) }
	for i := 0; i < groups; i++ {
		g := group("grp"+itoa(i), gsid(i))
		if i > 0 {
			g.Members = append(g.Members, dn("grp"+itoa(i/2))) // arbre : chaque groupe dans son parent
		}
		snap.Groups = append(snap.Groups, g)
	}
	// grp0 est membre de Domain Admins : tout l'arbre atteint le Tier 0 par appartenance.
	for i := range snap.Groups {
		if snap.Groups[i].SID.Equal(sidDA) {
			snap.Groups[i].Members = append(snap.Groups[i].Members, dn("grp0"))
		}
	}
	for i := 0; i < users; i++ {
		u := user("u"+itoa(i), dom.WithRID(uint32(100000+i)), 513, true)
		if i%50 == 0 {
			u.AllowedToDelegateTo = []string{"ldap/dc01.corp.test"}
			u.UserAccountControl |= model.UACTrustedToAuthForDelegation
		}
		u.MemberOf = []string{dn("grp" + itoa(i%groups))}
		snap.Users = append(snap.Users, u)
	}
	for i := 0; i < comps; i++ {
		c := model.Computer{
			Principal:   model.Principal{Object: model.Object{DN: "CN=PC" + itoa(i)}, SID: dom.WithRID(uint32(300000 + i)), SAMAccountName: "PC" + itoa(i) + "$"},
			Account:     model.Account{PrimaryGroupID: 515, Enabled: true},
			DNSHostName: "pc" + itoa(i) + ".corp.test",
		}
		if i%50 == 0 {
			c.UserAccountControl |= model.UACTrustedForDelegation
			c.AllowedToActOnBehalf = sd(t, sidDA, allow(sidSvc, winsec.DSGenericAll))
		}
		snap.Computers = append(snap.Computers, c)
	}
	start := time.Now()
	r := Build(snap, collectNow)
	elapsed := time.Since(start)
	t.Logf("%d chemins d'attaque, %d arêtes hors ACL, %s", len(r.AttackPaths), len(r.HopEdges), elapsed)
	if len(r.AttackPaths) == 0 || elapsed > 60*time.Second {
		t.Errorf("chemins %d, durée %s", len(r.AttackPaths), elapsed)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// Le compte machine d'une autorité contrôle sa propre autorité par conception :
// pas de chemin ESC5 ; un autre compte avec le même droit en a un.
func TestAttackPathESC5IgnoresCAHost(t *testing.T) {
	snap := testSnapshot(t)
	sidCA := dom.WithRID(1400)
	snap.Computers = []model.Computer{{
		Principal:   model.Principal{Object: model.Object{DN: "CN=CA01"}, SID: sidCA, SAMAccountName: "CA01$"},
		Account:     model.Account{PrimaryGroupID: 515, Enabled: true},
		DNSHostName: "ca01.corp.test",
	}}
	es := &snap.ADCS.EnrollmentServices[0]
	es.SecurityDescriptor = sd(t, sidBA, allow(sidBA, winsec.DSGenericAll), allow(sidCA, winsec.DSGenericAll), allow(sidAlice, winsec.DSGenericAll))
	r := Build(snap, collectNow)
	if p := findPath(r, "CA01$"); p != nil {
		t.Errorf("CA01$ ne doit pas avoir de chemin : %+v", p)
	}
	if p := findPath(r, "alice"); p == nil || !strings.Contains(p.Steps[0], "ESC5") {
		t.Errorf("alice : %+v", p)
	}
}

// Administrateur local imposé par GPO : un hôte Tier 0 est une cible, un hôte
// ordinaire ne sert que de relais, les DC sont ignorés.
func TestAttackPathLocalAdmin(t *testing.T) {
	snap := attackSnapshot(t)
	r := Build(snap, collectNow)
	admin := sidSvc.String()
	hosts := func(tier string) []*Computer {
		var out []*Computer
		for i := range r.Computers {
			c := r.Computers[i]
			if c.SAMAccountName == "SRV01$" || c.DomainController {
				c.Tier = tier
				out = append(out, &c)
			}
		}
		return out
	}
	run := func(tier string, filtered bool) []ControlPath {
		g := []GPOLocalGroup{{GPO: "Admins", Filtered: filtered, admins: []string{admin}, hosts: hosts(tier)}}
		return r.Directory.AttackPaths(r.ControlEdges, r.Directory.HopEdges(snap, nil, nil, nil, g))
	}
	find := func(ps []ControlPath) *ControlPath {
		for i := range ps {
			if ps[i].Name == "svc_pki" {
				return &ps[i]
			}
		}
		return nil
	}
	p := find(run(Tier0, false))
	if p == nil || p.Length != 1 || p.Target != "SRV01$" || !p.ViaLocalAdmin || p.ViaKerberos || p.Conditional ||
		!strings.Contains(p.Steps[0], "svc_pki : administrateur local (GPO Admins) sur SRV01$") {
		t.Fatalf("hôte Tier 0 : %+v", p)
	}
	if p := find(run(Tier0, true)); p == nil || !p.Conditional {
		t.Errorf("préférence ciblée : %+v", p)
	}
	if p := find(run(Tier1, false)); p != nil {
		t.Errorf("hôte ordinaire sans suite : %+v", p)
	}
}
