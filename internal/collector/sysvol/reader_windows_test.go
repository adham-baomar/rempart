// internal/collector/sysvol/reader_windows_test.go
//
// Lecteur natif sur un dossier local : le descripteur renvoyé est décodable
// par winsec, avec propriétaire et DACL, et le parcours trouve les fichiers.

//go:build windows

package sysvol

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestNativeReader(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "Machine", "Scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Machine", "Scripts", "run.ps1"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NativeReader()
	for _, rel := range []string{".", "Machine/Scripts/run.ps1"} {
		raw, err := r.SecurityDescriptor(dir, rel)
		if err != nil {
			t.Fatalf("%s : %v", rel, err)
		}
		desc, err := winsec.ParseSecurityDescriptor(raw)
		if err != nil || desc.Owner == nil || desc.DACL == nil {
			t.Fatalf("%s : descripteur %+v, %v", rel, desc, err)
		}
		t.Logf("%s : %s", rel, desc.String())
	}
	fsys, err := r.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	_ = fs.WalkDir(fsys, ".", func(string, fs.DirEntry, error) error { n++; return nil })
	if n != 4 {
		t.Errorf("%d entrées parcourues, 4 attendues", n)
	}
	gpos := []model.GPO{{DisplayName: "local", FileSysPath: `\\localhost\` + filepath.VolumeName(dir)[:1] + `$` + dir[2:]}}
	if ok, w, err := Collect(context.Background(), r, "", gpos); !ok || err != nil {
		t.Logf("partage administratif local indisponible (%v %v %v) : test UNC ignoré", ok, w, err)
	} else if gpos[0].Sysvol == nil || len(gpos[0].Sysvol.SecurityDescriptor) == 0 {
		t.Errorf("collecte UNC : %+v", gpos[0].Sysvol)
	}
}
