// internal/cli/sign_test.go
package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignAndVerify(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "cle")
	t.Setenv(envKeyPassphrase, "une phrase assez longue")
	if code, out, e := run(t, "keygen", "--sign", "-o", key); code != ExitOK || !strings.Contains(out, key+".pub") {
		t.Fatalf("keygen --sign : %d %s", code, e)
	}
	if code, _, _ := run(t, "keygen", "--sign", "-o", key); code != ExitUsage {
		t.Errorf("clé écrasée : %d", code)
	}
	a, b := filepath.Join(dir, "snapshot.json"), filepath.Join(dir, "rapport.html")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte("contenu de "+p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, _ := run(t, "sign", a, filepath.Join(dir, "absent"), "--key", key); code != ExitUsage {
		t.Error("fichier absent accepté")
	}
	if _, err := os.Stat(a + ".sig"); err == nil {
		t.Error("lot à moitié signé")
	}
	if code, out, e := run(t, "sign", a, b, "--key", key); code != ExitOK || !strings.Contains(out, "SHA256:") {
		t.Fatalf("sign : %d %s", code, e)
	}
	code, out, e := run(t, "verify", a, b, "--signers", key+".pub")
	if code != ExitOK || strings.Count(out, "Valide ") != 2 {
		t.Fatalf("verify : %d %s %s", code, out, e)
	}
	if err := os.WriteFile(b, []byte("modifié"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = run(t, "verify", a, b, "--signers", key+".pub")
	if code != ExitError || !strings.Contains(out, "ÉCHEC  rapport.html") || !strings.Contains(out, "Valide snapshot.json") {
		t.Errorf("modification non vue : %d %s", code, out)
	}
	t.Setenv(envKeyPassphrase, "une autre phrase de passe")
	if code, _, _ := run(t, "sign", a, "--key", key); code != ExitUsage {
		t.Errorf("mauvaise phrase de passe : %d", code)
	}
}
