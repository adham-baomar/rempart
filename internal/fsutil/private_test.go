// internal/fsutil/private_test.go

package fsutil

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileReplacesAndCreateNewRefuses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rapport.json")
	for _, want := range []string{"ancien contenu", "nouveau"} {
		if err := WriteFile(p, []byte(want)); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != want {
			t.Fatalf("contenu %q, %v", b, err)
		}
	}
	if _, err := CreateNew(p); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("CreateNew sur un fichier existant : %v", err)
	}
}

func TestOpenAppendKeepsContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal.log")
	for _, line := range []string{"un\n", "deux\n"} {
		f, err := OpenAppend(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, line); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(p); string(b) != "un\ndeux\n" {
		t.Fatalf("contenu %q", b)
	}
}

func TestWriteAtomicFailureLeavesTarget(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rapport.json")
	if err := WriteFile(p, []byte("intact")); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	if err := WriteAtomic(p, ".rempart-*.tmp", func(io.Writer) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("erreur %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "intact" {
		t.Fatalf("contenu %q", b)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("fichier temporaire resté : %v", left)
	}
}
