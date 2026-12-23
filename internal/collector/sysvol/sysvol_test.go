// internal/collector/sysvol/sysvol_test.go
//
// Lecture SYSVOL avec un lecteur simulé : réécriture du chemin vers le DC,
// conservation des seules entrées aux permissions propres, GPO illisible,
// partage inaccessible et absence de lecteur.
package sysvol

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

var (
	sidDA = winsec.MustParseSIDString("S-1-5-21-1-2-3-512")
	sidAU = winsec.MustParseSIDString("S-1-5-11")
)

func mkSD(t *testing.T, protected bool, aces ...winsec.ACE) []byte {
	t.Helper()
	desc := &winsec.SecurityDescriptor{Owner: &sidDA, DACL: &winsec.ACL{ACEs: aces}}
	if protected {
		desc.Control = winsec.SEDACLProtected
	}
	b, err := desc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ace(sid winsec.SID, mask winsec.AccessMask, flags winsec.ACEFlags) winsec.ACE {
	return winsec.ACE{Type: winsec.ACETypeAccessAllowed, Flags: flags, Mask: mask, SID: sid}
}

// fakeReader sert un arbre par chemin UNC ; sds associe « unc|rel » à un descripteur.
type fakeReader struct {
	trees map[string]fstest.MapFS
	sds   map[string][]byte
	calls []string
}

func (f *fakeReader) Open(unc string) (fs.FS, error) {
	if t, ok := f.trees[unc]; ok {
		return t, nil
	}
	return nil, fs.ErrNotExist
}

func (f *fakeReader) SecurityDescriptor(unc, rel string) ([]byte, error) {
	f.calls = append(f.calls, unc+"|"+rel)
	if sd, ok := f.sds[unc+"|"+rel]; ok {
		return sd, nil
	}
	return nil, errors.New("accès refusé")
}

func TestUNCPath(t *testing.T) {
	got, err := UNCPath(`\\corp.test\SysVol\corp.test\Policies\{G}`, "dc01.corp.test")
	if err != nil || got != `\\dc01.corp.test\SysVol\corp.test\Policies\{G}` {
		t.Errorf("%q %v", got, err)
	}
	for _, bad := range []string{`C:\Windows`, `\\host`, `\\host\`, `\\h\SysVol\..\..\x`} {
		if _, err := UNCPath(bad, "dc"); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestCollect(t *testing.T) {
	const dc = "dc01.corp.test"
	ok1 := `\\dc01.corp.test\SysVol\corp.test\Policies\{A}`
	ko := `\\dc01.corp.test\SysVol\corp.test\Policies\{B}`
	inherited := mkSD(t, false, ace(sidDA, 0x1F01FF, winsec.ACEFlagInherited))
	explicit := mkSD(t, false, ace(sidAU, 0x2, 0), ace(sidDA, 0x1F01FF, winsec.ACEFlagInherited))
	protected := mkSD(t, true, ace(sidDA, 0x1F01FF, 0))

	r := &fakeReader{
		trees: map[string]fstest.MapFS{ok1: {
			"gpt.ini":                         {Data: []byte("[General]")},
			"Machine/Registry.pol":            {Data: []byte("PReg")},
			"Machine/Scripts/Startup/run.ps1": {Data: []byte("x")},
		}},
		sds: map[string][]byte{
			ok1 + "|.":                               mkSD(t, false, ace(sidDA, 0x1F01FF, 0)),
			ok1 + "|gpt.ini":                         inherited,
			ok1 + "|Machine":                         inherited,
			ok1 + "|Machine/Registry.pol":            explicit,
			ok1 + "|Machine/Scripts":                 protected,
			ok1 + "|Machine/Scripts/Startup":         inherited,
			ok1 + "|Machine/Scripts/Startup/run.ps1": inherited,
		},
	}
	gpos := []model.GPO{
		{DisplayName: "A", FileSysPath: `\\corp.test\SysVol\corp.test\Policies\{A}`},
		{DisplayName: "B", FileSysPath: `\\corp.test\SysVol\corp.test\Policies\{B}`},
		{DisplayName: "sans chemin"},
	}
	ok, warnings, err := Collect(context.Background(), r, dc, gpos)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	a := gpos[0].Sysvol
	if a == nil || a.Error != "" || a.Path != ok1 || len(a.SecurityDescriptor) == 0 || a.Truncated {
		t.Fatalf("GPO A : %+v", a)
	}
	var paths []string
	for _, e := range a.Entries {
		paths = append(paths, e.Path)
	}
	if strings.Join(paths, ",") != "Machine/Registry.pol,Machine/Scripts" || !a.Entries[1].Dir || a.Entries[0].Dir {
		t.Errorf("entrées : %+v", a.Entries)
	}
	if b := gpos[1].Sysvol; b == nil || b.Error == "" || b.Path != ko {
		t.Errorf("GPO B : %+v", b)
	}
	if gpos[2].Sysvol != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "GPO B") {
		t.Errorf("avertissements : %v / %+v", warnings, gpos[2].Sysvol)
	}
	for _, c := range r.calls {
		if !strings.HasPrefix(c, `\\dc01.corp.test\`) {
			t.Errorf("lecture hors du DC interrogé : %s", c)
		}
	}
}

func TestCollectAllFail(t *testing.T) {
	gpos := []model.GPO{{DisplayName: "A", FileSysPath: `\\corp\SysVol\corp\Policies\{A}`}}
	ok, _, err := Collect(context.Background(), &fakeReader{}, "dc", gpos)
	if ok || err == nil {
		t.Errorf("partage inaccessible : %v %v", ok, err)
	}
	if _, _, err := Collect(context.Background(), nil, "dc", gpos); !errors.Is(err, ErrUnsupported) {
		t.Errorf("sans lecteur : %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Collect(ctx, &fakeReader{}, "dc", gpos); !errors.Is(err, context.Canceled) {
		t.Errorf("annulation : %v", err)
	}
}
