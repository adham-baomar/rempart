// internal/simulate/simulate_test.go
package simulate_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/simulate"
	"github.com/adham-baomar/rempart/internal/winsec"
)

var (
	dom    = winsec.MustParseSIDString("S-1-5-21-1-2-3")
	now    = time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	sidDA  = dom.WithRID(512)
	sidDU  = dom.WithRID(513)
	sidBob = dom.WithRID(1001)
	sidAdm = dom.WithRID(1002)
	sidHD  = dom.WithRID(1100)
	sidEve = dom.WithRID(1003)
	sidGE  = dom.WithRID(1101)
)

const (
	base  = "DC=corp,DC=test"
	ouDN  = "OU=Admins," + base
	gpoDN = "CN={1111},CN=Policies,CN=System," + base
)

func dn(name string) string { return "CN=" + name + "," + base }

func allow(sid winsec.SID, mask winsec.AccessMask, flags winsec.ACEFlags) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeAccessAllowed, Flags: flags, Mask: mask, SID: sid}
}

func sd(t *testing.T, owner winsec.SID, aces ...winsec.ACE) []byte {
	t.Helper()
	b, err := (&winsec.SecurityDescriptor{Owner: &owner, Control: winsec.SEDACLPresent, DACL: &winsec.ACL{ACEs: aces}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func user(name, parent string, sid winsec.SID, raw []byte) model.User {
	return model.User{
		Principal: model.Principal{Object: model.Object{DN: "CN=" + name + "," + parent, Name: name, SecurityDescriptor: raw},
			SID: sid, SAMAccountName: name},
		Account: model.Account{Enabled: true, PrimaryGroupID: 513},
	}
}

func group(name string, sid winsec.SID, members ...string) model.Group {
	return model.Group{Principal: model.Principal{Object: model.Object{DN: dn(name), Name: name}, SID: sid, SAMAccountName: name},
		Members: members}
}

// snapshot : bob est membre de Helpdesk, qui contrôle l'administratrice adm
// (par une ACE héritée de l'UO Admins) ; eve est propriétaire de Domain Admins.
func snapshot(t *testing.T) *model.Snapshot {
	full := winsec.DSGenericAll
	da := group("Domain Admins", sidDA, "CN=adm,"+ouDN)
	da.SecurityDescriptor = sd(t, sidEve, allow(sidDA, full, 0))
	return &model.Snapshot{
		Meta:   model.Meta{StartedAt: now},
		Domain: model.Domain{Object: model.Object{DN: base}, DNSName: "corp.test", NetBIOSName: "CORP", SID: dom},
		Users: []model.User{
			user("bob", base, sidBob, nil),
			user("eve", base, sidEve, nil),
			user("adm", ouDN, sidAdm, sd(t, sidDA, allow(sidHD, full, winsec.ACEFlagInherited))),
		},
		Groups: []model.Group{da, group("Domain Users", sidDU), group("Helpdesk", sidHD, dn("bob")),
			group("GPO Editors", sidGE, dn("eve"))},
		Containers: &model.Containers{
			Items: []model.Container{
				{Object: model.Object{DN: base, ObjectClass: []string{"domainDNS"}}},
				{Object: model.Object{DN: ouDN, ObjectClass: []string{"organizationalUnit"},
					SecurityDescriptor: sd(t, sidDA, allow(sidHD, full, winsec.ACEFlagContainerInherit))},
					GPLink: "[LDAP://" + gpoDN + ";0]"},
			},
			GPOs: []model.GPO{{Object: model.Object{DN: gpoDN, Name: "{1111}",
				SecurityDescriptor: sd(t, sidDA, allow(sidGE, full, 0))}, DisplayName: "Outils"}},
		},
	}
}

func run(t *testing.T, args ...string) *simulate.Outcome {
	t.Helper()
	snap := snapshot(t)
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.NewEngine(loaded)
	if err != nil {
		t.Fatal(err)
	}
	state := func() simulate.State {
		er := enrich.Build(snap, now)
		return simulate.Capture(er, report.BuildWith(snap, engine.Run(snap, er), "test", now, nil, ""))
	}
	before := state()
	var changes []simulate.Change
	for i := 0; i+1 < len(args); i += 2 {
		c, err := simulate.Parse(args[i], args[i+1])
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, c)
	}
	applied, err := simulate.Apply(snap, changes)
	if err != nil {
		t.Fatal(err)
	}
	o, err := simulate.Compare(before, state(), applied)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func sources(l []simulate.Path) []string {
	var out []string
	for _, p := range l {
		out = append(out, p.Source)
	}
	return out
}

func TestRemoveMemberDesPorteursDeDroit(t *testing.T) {
	o := run(t, simulate.KindRemoveMember, `CORP\bob>Helpdesk`)
	// Le chemin de Helpdesk reste, mais bob n'est plus exposé.
	if len(o.Closed) != 0 || !slices.Contains(o.NoLongerExpose, "bob") || slices.Contains(o.NoLongerExpose, "eve") {
		t.Errorf("fermés %v, plus exposés %v", sources(o.Closed), o.NoLongerExpose)
	}
}

func TestRemoveACEDuConteneurEtCopiesHeritees(t *testing.T) {
	o := run(t, simulate.KindRemoveACE, "Helpdesk>Admins")
	if !slices.Contains(sources(o.Closed), "Helpdesk") || !slices.Contains(o.NoLongerExpose, "bob") {
		t.Errorf("fermés %v, plus exposés %v", sources(o.Closed), o.NoLongerExpose)
	}
	if d := o.Changes[0].Description; !strings.Contains(d, "copies sur 1 objet") {
		t.Errorf("copies héritées non retirées : %s", d)
	}
}

// Les noms tels que les chemins les écrivent (« OU=Admins ») sont acceptés.
func TestNomDeConteneurDesChemins(t *testing.T) {
	if o := run(t, simulate.KindRemoveACE, "Helpdesk>OU=Admins"); !slices.Contains(sources(o.Closed), "Helpdesk") {
		t.Errorf("fermés %v", sources(o.Closed))
	}
	run(t, simulate.KindUnlinkGPO, "Outils>OU=Admins")
}

func TestRemoveACEHeriteeSeuleAvertit(t *testing.T) {
	o := run(t, simulate.KindRemoveACE, "Helpdesk>adm")
	if len(o.Changes[0].Warnings) != 1 {
		t.Errorf("avertissements : %v", o.Changes[0].Warnings)
	}
}

func TestRemoveACEProprietaire(t *testing.T) {
	o := run(t, simulate.KindRemoveACE, "eve>Domain Admins")
	if !slices.Contains(sources(o.Closed), "eve") || !strings.Contains(o.Changes[0].Description, "propriétaire remplacé") {
		t.Errorf("%s ; fermés %v", o.Changes[0].Description, sources(o.Closed))
	}
}

func TestUnlinkGPO(t *testing.T) {
	// GPO Editors contrôle une GPO appliquée à l'administratrice.
	o := run(t, simulate.KindUnlinkGPO, "Outils>"+ouDN)
	if !slices.Contains(sources(o.Closed), "GPO Editors") {
		t.Errorf("fermés %v, exposés %d -> %d", sources(o.Closed), o.ExposedBefore, o.ExposedAfter)
	}
}

func TestRetirerUnAdministrateur(t *testing.T) {
	o := run(t, simulate.KindRemoveMember, "adm>Domain Admins")
	if !slices.Contains(o.NoLongerTier0, "adm") || !slices.Contains(sources(o.Closed), "Helpdesk") {
		t.Errorf("Tier 0 quitté %v, fermés %v", o.NoLongerTier0, sources(o.Closed))
	}
}

func TestErreurs(t *testing.T) {
	for _, c := range []struct{ kind, arg, want string }{
		{simulate.KindRemoveMember, "eve>Helpdesk", "n'est pas membre direct"},
		{simulate.KindRemoveMember, "bob>Domain Users", "groupe principal"},
		{simulate.KindRemoveMember, "zoe>Helpdesk", "introuvable"},
		{simulate.KindRemoveACE, "bob>adm", "aucun droit en propre"},
		{simulate.KindRemoveACE, "bob>inconnu", "introuvable"},
		{simulate.KindUnlinkGPO, "Outils>" + base, "n'est pas liée"},
		{simulate.KindUnlinkGPO, "Absente>" + ouDN, "0 correspondance"},
	} {
		ch, err := simulate.Parse(c.kind, c.arg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := simulate.Apply(snapshot(t), []simulate.Change{ch}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s : %v (attendu %q)", c.kind, c.arg, err, c.want)
		}
	}
	for _, bad := range []string{"", "a", ">b", "a>"} {
		if _, err := simulate.Parse(simulate.KindRemoveACE, bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func analyzer(t *testing.T) simulate.Analyze {
	t.Helper()
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.NewEngine(loaded)
	if err != nil {
		t.Fatal(err)
	}
	return func(snap *model.Snapshot) (*enrich.Result, *report.Report) {
		er := enrich.Build(snap, now)
		return er, report.BuildWith(snap, engine.Run(snap, er), "test", now, nil, "")
	}
}

func TestSuggestFermeTousLesChemins(t *testing.T) {
	analyze := analyzer(t)
	p := simulate.Suggest(snapshot(t), 10, analyze)
	if p.Exposed == 0 || len(p.Steps) == 0 {
		t.Fatalf("plan vide : %+v", p)
	}
	last := p.Steps[len(p.Steps)-1]
	if last.Exposed != 0 || len(p.Remaining) != 0 {
		t.Errorf("restent %d compte(s), chemins %v", last.Exposed, sources(p.Remaining))
	}
	// Un droit hérité est proposé sur le conteneur qui le pose.
	text := ""
	for _, s := range p.Steps {
		text += s.Flag + "\n"
		if len(s.Warnings) != 0 {
			t.Errorf("%s : %v", s.Flag, s.Warnings)
		}
	}
	if !strings.Contains(text, "Helpdesk>"+ouDN) || strings.Contains(text, "Helpdesk>CN=adm") {
		t.Errorf("plan : %s", text)
	}
	for _, s := range p.Steps {
		if !strings.HasPrefix(s.Action, "Retirer ") || strings.Contains(s.Action, "DC=") {
			t.Errorf("action : %q", s.Action)
		}
	}
	// Les options affichées rejouent le plan.
	var changes []simulate.Change
	for _, s := range p.Steps {
		flag, arg, _ := strings.Cut(s.Flag, " ")
		kind := map[string]string{"--remove-member": simulate.KindRemoveMember, "--remove-ace": simulate.KindRemoveACE}[flag]
		c, err := simulate.Parse(kind, strings.Trim(arg, `"`))
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, c)
	}
	snap := snapshot(t)
	if _, err := simulate.Apply(snap, changes); err != nil {
		t.Fatal(err)
	}
	er, _ := analyze(snap)
	if n := len(er.Tier0Exposure()); n != 0 {
		t.Errorf("rejeu : %d compte(s) exposé(s)", n)
	}
	var out strings.Builder
	if err := p.WriteText(&out); err != nil || !strings.Contains(out.String(), "à rejouer : --remove-") {
		t.Errorf("%v %s", err, out.String())
	}
}

func TestSuggestRespecteLaBorne(t *testing.T) {
	if p := simulate.Suggest(snapshot(t), 1, analyzer(t)); len(p.Steps) != 1 || len(p.Remaining) == 0 {
		t.Errorf("%d étape(s), %d chemin(s) restant(s)", len(p.Steps), len(p.Remaining))
	}
}
