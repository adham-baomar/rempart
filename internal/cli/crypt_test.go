// internal/cli/crypt_test.go
package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func TestEncryptedSnapshot(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "cle.txt")
	t.Setenv(envKeyPassphrase, "une phrase assez longue")
	code, out, errOut := run(t, "keygen", "-o", key)
	if code != ExitOK || !strings.Contains(out, key+".pub") {
		t.Fatalf("keygen : %d %s", code, errOut)
	}
	if data, _ := os.ReadFile(key); strings.Contains(string(data), "AGE-SECRET-KEY") {
		t.Fatal("clé privée en clair malgré la phrase de passe")
	}
	if code, _, _ := run(t, "keygen", "-o", key); code != ExitUsage {
		t.Errorf("clé écrasée : %d", code)
	}

	snap := filepath.Join(dir, "snap.json.age")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap, "--encrypt-to", key+".pub"); code != ExitOK {
		t.Fatalf("collect : %d %s", code, e)
	}
	data, err := os.ReadFile(snap)
	if err != nil || !strings.HasPrefix(string(data), "age-encryption.org/v1\n") || strings.Contains(string(data), "corp.test") {
		t.Fatalf("snapshot non chiffré : %v", err)
	}

	// L'empreinte du rapport porte sur le fichier chiffré, tel que sur le disque.
	sum := sha256.Sum256(data)
	rep := filepath.Join(dir, "rapport.json")
	if code, _, e := run(t, "analyze", snap, "--identity", key, "-o", rep); code != ExitOK {
		t.Fatalf("analyze -o : %d %s", code, e)
	}
	if raw, err := os.ReadFile(rep); err != nil || !strings.Contains(string(raw), hex.EncodeToString(sum[:])) {
		t.Errorf("empreinte du snapshot chiffré absente du rapport : %v", err)
	}

	for _, cmd := range []string{"analyze", "inspect", "merge"} {
		if code, _, e := run(t, cmd, snap, "--identity", key); code != ExitOK {
			t.Errorf("%s : %d %s", cmd, code, e)
		}
		if code, _, e := run(t, cmd, snap); code != ExitUsage || !strings.Contains(e, "--identity") {
			t.Errorf("%s sans clé : %d %s", cmd, code, e)
		}
	}

	// Tronqué ou altéré : refusé, jamais lu à moitié.
	bad := filepath.Join(dir, "bad.age")
	flipped := append([]byte(nil), data...)
	flipped[len(flipped)-5] ^= 1
	for name, content := range map[string][]byte{"tronqué": data[:len(data)-20], "altéré": flipped} {
		if err := os.WriteFile(bad, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := run(t, "analyze", bad, "--identity", key); code == ExitOK {
			t.Errorf("%s : accepté", name)
		}
	}

	t.Setenv(envKeyPassphrase, "mauvaise phrase de passe")
	if code, _, e := run(t, "analyze", snap, "--identity", key); code != ExitUsage || !strings.Contains(e, "phrase de passe") {
		t.Errorf("mauvaise phrase : %d %s", code, e)
	}

	// Une autre clé n'ouvre pas le fichier.
	other := filepath.Join(dir, "autre.txt")
	if code, _, e := run(t, "keygen", "-o", other, "--no-passphrase"); code != ExitOK {
		t.Fatal(e)
	}
	if code, _, _ := run(t, "analyze", snap, "--identity", other); code != ExitUsage {
		t.Errorf("autre clé : %d", code)
	}
}

func TestEncryptToInvalid(t *testing.T) {
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	sess := collectortest.New()
	code, _, _ := runCollectCLI(t, env, sess, "--server", "dc01", "-u", "audit", "-o", filepath.Join(t.TempDir(), "s"), "--encrypt-to", "age1pasunecle")
	if code != ExitUsage {
		t.Errorf("code %d", code)
	}
}
