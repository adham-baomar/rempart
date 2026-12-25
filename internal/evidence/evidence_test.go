package evidence

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

var dom = winsec.MustParseSIDString("S-1-5-21-1-2-3")

// lab : le groupe « L’équipe » (bob) et alice contrôlent « cible », membre
// des Opérateurs d'impression.
func lab(t *testing.T) *model.Snapshot {
	t.Helper()
	sd := func(trustees ...winsec.SID) []byte {
		d := winsec.SecurityDescriptor{Owner: ptr(dom.WithRID(512)), DACL: &winsec.ACL{}}
		for _, s := range trustees {
			d.DACL.ACEs = append(d.DACL.ACEs, winsec.ACE{Type: winsec.ACETypeAccessAllowed, Mask: 0x000f01ff, SID: s})
		}
		b, err := d.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	principal := func(name string, sid winsec.SID) model.Principal {
		return model.Principal{Object: model.Object{DN: "CN=" + name + ",DC=corp,DC=test", Name: name}, SID: sid, SAMAccountName: name}
	}
	user := func(name string, rid uint32) model.User {
		return model.User{Principal: principal(name, dom.WithRID(rid)), Account: model.Account{Enabled: true, PrimaryGroupID: 513}}
	}
	group := func(name string, sid winsec.SID, members ...string) model.Group {
		for i := range members {
			members[i] = "CN=" + members[i] + ",DC=corp,DC=test"
		}
		return model.Group{Principal: principal(name, sid), Members: members}
	}
	target := user("cible", 1001)
	target.GUID = winsec.MustParseGUID("11111111-2222-3333-4444-555555555555")
	target.SecurityDescriptor = sd(dom.WithRID(1100), dom.WithRID(1003))
	frank := user("frank", 1005)
	frank.SecurityDescriptor = sd(dom.WithRID(1004))
	return &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta:          model.Meta{StartedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)},
		Domain:        model.Domain{Object: model.Object{DN: "DC=corp,DC=test"}, DNSName: "corp.test", SID: dom},
		Users:         []model.User{target, user("bob", 1002), user("alice", 1003), user("eve", 1004), frank},
		Groups: []model.Group{
			group("L’équipe", dom.WithRID(1100), "bob", "frank"),
			group("Print Operators", winsec.MustParseSIDString("S-1-5-32-550"), "cible"),
		},
	}
}

func ptr[T any](v T) *T { return &v }

func build(t *testing.T) *Set {
	snap := lab(t)
	return Build(snap, enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{}))
}

func TestPester(t *testing.T) {
	s := build(t)
	if s.Paths() != 3 || s.Checkable() != 3 {
		t.Fatalf("chemins : %d, testables : %d", s.Paths(), s.Checkable())
	}
	var b bytes.Buffer
	if err := s.WritePester(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"\ufeff#", "L’’équipe", "Test-RmpMember 'corp.test' 'S-1-5-21-1-2-3-1100' 'S-1-5-21-1-2-3-1005'", "Test-RmpRight 'corp.test' '11111111-2222-3333-4444-555555555555' 'S-1-5-21-1-2-3-1100'"} {
		if !strings.Contains(out, want) {
			t.Errorf("absent : %q\n%s", want, out)
		}
	}
	// Pour l'essai avec un annuaire simulé (scripts PowerShell).
	if dir := os.Getenv("RMP_PESTER_OUT"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "lab.Tests.ps1"), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPSQuote(t *testing.T) {
	for in, want := range map[string]string{
		"a'b": "'a''b'", "x’); calc #": "'x’’); calc #'", "a\r\nb": "'a  b'", "$(calc)`": "'$(calc)`'",
	} {
		if got := psQuote(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}

func TestSigma(t *testing.T) {
	s := build(t)
	list, err := s.SigmaRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("%d règles", len(list))
	}
	all := ""
	for _, r := range list {
		var m struct {
			Title, ID string
			Detection map[string]any
		}
		if err := yaml.Unmarshal(r.Content, &m); err != nil || m.Title == "" || len(m.ID) != 36 || (m.Detection["condition"] != "1 of sel_* and auteur" && m.Detection["condition"] != "sel_ajout") {
			t.Errorf("%s : %v %+v", r.Name, err, m)
		}
		all += string(r.Content)
		if dir := os.Getenv("RMP_PESTER_OUT"); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, r.Name), r.Content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	// L'auteur d'un droit de groupe est son membre, pas le groupe.
	if !strings.Contains(all, "S-1-5-21-1-2-3-1002") || strings.Contains(all, "- S-1-5-21-1-2-3-1100") {
		t.Errorf("auteurs :\n%s", all)
	}
	again, _ := s.SigmaRules()
	if string(again[0].Content) != string(list[0].Content) {
		t.Error("export instable")
	}
}

// Une GPO que personne ne contrôle atteint le Tier 0 et s'applique à des
// comptes : elle ne doit pas être dessinée.
func TestGraphOmitsUncontrolledStructure(t *testing.T) {
	snap := lab(t)
	er := enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{})
	before := er.AttackGraph()
	var from, to *enrich.Principal
	for _, e := range er.ControlEdges {
		from, to = e.Trustee, e.Target
	}
	gpo := &enrich.Principal{SID: "gpo:libre", Name: "GPO libre", Kind: "gpo"}
	er.HopEdges = append(er.HopEdges,
		enrich.ControlEdge{Trustee: gpo, Target: to, Kind: enrich.EdgeGPO},
		enrich.ControlEdge{Trustee: gpo, Target: from, Kind: enrich.EdgeGPO})
	after := er.AttackGraph()
	if len(after.Nodes) != len(before.Nodes) || len(after.Edges) != len(before.Edges) {
		t.Errorf("structure dessinée : %d/%d nœuds, %d/%d liens", len(after.Nodes), len(before.Nodes), len(after.Edges), len(before.Edges))
	}
}

func TestGraph(t *testing.T) {
	snap := lab(t)
	er := enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{})
	d := graphOf("corp.test", er.AttackGraph())
	// Le graphe compte les mêmes comptes que l'exposition du Tier 0.
	reach := map[int]bool{}
	for i, n := range d.Nodes {
		reach[i] = n.Tier0
	}
	for changed := true; changed; {
		changed = false
		for _, e := range d.Edges {
			if reach[e.To] && !reach[e.From] {
				reach[e.From], changed = true, true
			}
		}
	}
	exposed := 0
	for i, n := range d.Nodes {
		if reach[i] && !n.Tier0 {
			exposed += n.Weight
		}
	}
	if want := len(er.Tier0Exposure()); exposed != want || want == 0 {
		t.Errorf("exposés : %d, attendu %d (%+v)", exposed, want, d)
	}
	cuts := 0
	for _, e := range d.Edges {
		if e.Cut != "" {
			cuts++
		}
	}
	if cuts != len(d.Edges) {
		t.Errorf("liens coupables : %d sur %d", cuts, len(d.Edges))
	}
	var b bytes.Buffer
	d.Nodes[0].Name = "</script><script>alert(1)</script>"
	s := Build(snap, er)
	s.graph.Nodes[0].Name = d.Nodes[0].Name
	if err := s.WriteGraph(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "<script>alert") || strings.Contains(b.String(), "__DATA__") || strings.Contains(b.String(), "http://cdn") {
		t.Error("page non sûre")
	}
	if dir := os.Getenv("RMP_PESTER_OUT"); dir != "" {
		var page bytes.Buffer
		if err := build(t).WriteGraph(&page); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "graph.html"), page.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
