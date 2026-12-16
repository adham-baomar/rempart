// internal/model/forest_test.go
package model

import (
	"bytes"
	"strings"
	"testing"
)

func TestReadInputSnapshotAndForest(t *testing.T) {
	var buf bytes.Buffer
	s := &Snapshot{Domain: Domain{DNSName: "corp.test"}}
	if err := s.WriteJSON(&buf, false); err != nil {
		t.Fatal(err)
	}
	in, err := ReadInput(&buf)
	if err != nil || in.Snapshot == nil || in.Forest != nil || len(in.Snapshots()) != 1 {
		t.Fatalf("snapshot : %v %+v", err, in)
	}
	if got, err := in.Select("CORP.test"); err != nil || got != in.Snapshot {
		t.Errorf("Select du domaine du snapshot : %v", err)
	}
	if _, err := in.Select("emea.corp.test"); err == nil {
		t.Error("Select d'un autre domaine accepté")
	}

	b := &ForestBundle{
		Forest: Forest{RootDomain: "corp.test", Domains: []ForestDomain{{DNSName: "corp.test", Root: true}, {DNSName: "emea.corp.test"}}},
		Domains: []*Snapshot{
			{Domain: Domain{DNSName: "corp.test"}},
			{Domain: Domain{DNSName: "emea.corp.test"}},
		},
	}
	buf.Reset()
	if err := b.WriteJSON(&buf, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"kind": "forest"`) {
		t.Fatalf("kind absent :\n%s", buf.String())
	}
	in, err = ReadInput(&buf)
	if err != nil || in.Forest == nil || len(in.Snapshots()) != 2 {
		t.Fatalf("forêt : %v %+v", err, in)
	}
	if _, err := in.Select(""); err == nil || !strings.Contains(err.Error(), "corp.test, emea.corp.test") {
		t.Errorf("Select sans domaine : %v", err)
	}
	if got, err := in.Select("EMEA.corp.test"); err != nil || got.Domain.DNSName != "emea.corp.test" {
		t.Errorf("Select emea : %v", err)
	}
	if in.Forest.Forest.Domain("EMEA.CORP.TEST") == nil || in.Forest.Forest.Domain("x") != nil {
		t.Error("Forest.Domain")
	}
}

func TestReadInputErrors(t *testing.T) {
	cases := map[string]string{
		`{"kind":"forest","schema_version":1,"domains":[]}`:                     "aucun domaine",
		`{"kind":"forest","schema_version":9,"domains":[]}`:                     "plus récent",
		`{"kind":"forest","schema_version":1,"domains":[{"schema_version":0}]}`: "sans schema_version",
		`{"kind":"forest","schema_version":1,"domains":[null]}`:                 "vide",
		`{"kind":"autre","schema_version":1}`:                                   "inconnu",
		`{"schema_version":0}`:                                                  "sans schema_version",
		`pas du json`:                                                           "lecture du snapshot",
	}
	for data, want := range cases {
		if _, err := ReadInput(strings.NewReader(data)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v (attendu %q)", data, err, want)
		}
	}
}

func TestForestSortAndWritableDCs(t *testing.T) {
	f := Forest{Domains: []ForestDomain{
		{DNSName: "b.corp.test"},
		{DNSName: "a.corp.test", DCs: []ForestDC{{Host: "z"}, {Host: "a", RODC: true}, {Host: "m"}}},
		{DNSName: "corp.test", Root: true},
	}}
	f.Sort()
	if f.Domains[0].DNSName != "corp.test" || f.Domains[1].DNSName != "a.corp.test" || f.Domains[2].DNSName != "b.corp.test" {
		t.Errorf("ordre : %+v", f.Domains)
	}
	if w := f.Domains[1].WritableDCs(); strings.Join(w, ",") != "m,z" {
		t.Errorf("DC inscriptibles : %v", w)
	}
}
