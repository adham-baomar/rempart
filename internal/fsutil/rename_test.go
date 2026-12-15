// internal/fsutil/rename_test.go

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceExisting(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	if err := os.WriteFile(dst, []byte("ancien"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("nouveau"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(src, dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "nouveau" {
		t.Fatalf("contenu : %q", b)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("source toujours présente : %v", err)
	}
}

func TestReplaceMissingSource(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(dst, []byte("ancien"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(filepath.Join(dir, "absent"), dst); err == nil {
		t.Fatal("erreur attendue")
	}
	if b, _ := os.ReadFile(dst); string(b) != "ancien" {
		t.Fatalf("destination modifiée : %q", b)
	}
}
