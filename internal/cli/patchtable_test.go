// internal/cli/patchtable_test.go
package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPatchTableMustBeSigned(t *testing.T) {
	dir := t.TempDir()
	table := filepath.Join(dir, "table.json")
	key := filepath.Join(dir, "k")
	if err := os.WriteFile(table, []byte(`{"format":1,"date":"2027-01-01","builds":[20348],"entries":[{"cve":"CVE-X","title":"t","published":"2027-01-01","source":"s","fixed":{"20348":1}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	private, public, err := generateSigningKey("")
	if err != nil {
		t.Fatal(err)
	}
	for p, b := range map[string][]byte{key: private, key + ".pub": public} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := patchFlags{table: table, signers: key + ".pub"}
	if _, _, err := f.load(); err == nil {
		t.Fatal("table non signée acceptée")
	}
	if _, _, err := (&patchFlags{table: table}).load(); err == nil {
		t.Fatal("--patch-table sans --patch-signers accepté")
	}
	if code, _, out := run(t, "sign", table, "--key", key); code != ExitOK {
		t.Fatal(out)
	}
	got, src, err := f.load()
	if err != nil || got.Date != "2027-01-01" || src.SignedBy == "" || src.SHA256 == "" {
		t.Fatalf("%v %+v %+v", err, got, src)
	}
	// Un octet ajouté après la signature la casse.
	data, _ := os.ReadFile(table)
	if err := os.WriteFile(table, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.load(); err == nil {
		t.Fatal("table modifiée acceptée")
	}
}
