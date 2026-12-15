// internal/fsutil/rename_windows_test.go

//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Un autre programme garde la destination ouverte puis la ferme : Replace doit
// réussir grâce aux nouveaux essais.
func TestReplaceRetriesWhileOpen(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	if err := os.WriteFile(dst, []byte("ancien"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("nouveau"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		f.Close()
	}()
	if err := Replace(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "nouveau" {
		t.Fatalf("contenu : %q", b)
	}
}

// La destination reste ouverte : échec explicite, destination intacte.
func TestReplaceStillOpen(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	if err := os.WriteFile(dst, []byte("ancien"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("nouveau"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = Replace(src, dst)
	if err == nil || !strings.Contains(err.Error(), "autre programme") {
		t.Fatalf("erreur attendue, obtenu %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "ancien" {
		t.Fatalf("destination modifiée : %q", b)
	}
}
