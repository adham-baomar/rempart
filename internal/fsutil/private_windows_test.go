// internal/fsutil/private_windows_test.go

//go:build windows

package fsutil

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// assertPrivate vérifie : DACL protégée, une seule ACE, pour le compte courant.
func assertPrivate(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if owner, _, err := sd.Owner(); err != nil || !owner.Equals(user.User.Sid) {
		t.Errorf("%s : propriétaire %v, %v", path, owner, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("%s : DACL absente : %v", path, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 || dacl.AceCount != 1 {
		t.Fatalf("%s : DACL non protégée ou %d ACE : %s", path, dacl.AceCount, sd)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !sid.Equals(user.User.Sid) {
		t.Errorf("%s : ACE pour %v", path, sid)
	}
}

func TestPrivateDACL(t *testing.T) {
	dir := t.TempDir()
	if ok, err := CanRestrict(dir); err != nil || !ok {
		t.Fatalf("CanRestrict : %v, %v", ok, err)
	}

	// Remplacement d'un fichier aux droits hérités, nom long compris.
	for _, name := range []string{"rapport.json", strings.Repeat("a", 200) + ".json"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("ancien"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteFile(p, []byte("nouveau")); err != nil {
			t.Fatal(err)
		}
		assertPrivate(t, p)
		if b, err := os.ReadFile(p); err != nil || string(b) != "nouveau" {
			t.Fatalf("le compte courant doit relire : %q, %v", b, err)
		}
	}

	for name, open := range map[string]func(string) (*os.File, error){"cle.txt": CreateNew, "journal.log": OpenAppend} {
		p := filepath.Join(dir, name)
		f, err := open(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, "x"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		assertPrivate(t, p)
	}
}

func TestInheritPermissions(t *testing.T) {
	SetInheritPermissions(true)
	defer SetInheritPermissions(false)
	p := filepath.Join(t.TempDir(), "partage.json")
	if err := WriteFile(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if control, _, err := sd.Control(); err != nil || control&windows.SE_DACL_PROTECTED != 0 {
		t.Fatalf("DACL héritée attendue : %s, %v", sd, err)
	}
}
