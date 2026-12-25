// internal/evidence/sshsig_test.go
package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newKey(t testing.TB) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, priv
}

func digests(t testing.TB, content string) Digests {
	t.Helper()
	d, err := Hash(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSignVerify(t *testing.T) {
	key, _ := newKey(t)
	other, _ := newKey(t)
	d := digests(t, "preuve")
	sig, err := Sign(key, d)
	if err != nil {
		t.Fatal(err)
	}
	signers := []Signer{{Name: "autre", Key: other.PublicKey()}, {Name: "auditeur", Key: key.PublicKey()}}
	if s, err := Verify(sig, d, signers); err != nil || s.Name != "auditeur" {
		t.Fatalf("Verify : %v %v", s.Name, err)
	}
	if _, err := Verify(sig, digests(t, "preuvf"), signers); !errors.Is(err, ErrBadSignature) {
		t.Errorf("fichier modifié : %v", err)
	}
	if _, err := Verify(sig, d, signers[:1]); !errors.Is(err, ErrUnknownSigner) {
		t.Errorf("clé inconnue : %v", err)
	}
	for _, bad := range []string{"", "x", "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n", string(sig) + "reste"} {
		if _, err := Verify([]byte(bad), d, signers); err == nil {
			t.Errorf("signature acceptée : %q", bad)
		}
	}
}

func TestParseSigners(t *testing.T) {
	key, _ := newKey(t)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))
	for line, want := range map[string]string{
		"alice " + pub: "alice",
		pub + " poste": "poste",
		`bob namespaces="git,rempart-evidence" ` + pub: "bob",
	} {
		s, err := ParseSigners([]byte("# liste\n\n" + line + "\r\n"))
		if err != nil || len(s) != 1 || s[0].Name != want {
			t.Errorf("%q : %v %v", line, s, err)
		}
	}
	for _, line := range []string{"", "alice", `a namespaces="rempart-release" ` + pub, `a valid-before="20200101" ` + pub, "a cert-authority " + pub, "a ssh-rsa AAAA"} {
		if _, err := ParseSigners([]byte(line)); err == nil {
			t.Errorf("%q accepté", line)
		}
	}
}

// Les signatures doivent se vérifier avec ssh-keygen, et l'inverse.
func TestOpenSSHInterop(t *testing.T) {
	tool, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen absent")
	}
	key, priv := newKey(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "rapport.json")
	signers := filepath.Join(dir, "signers")
	keyFile := filepath.Join(dir, "cle")
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(key, digests(t, "contenu"))
	if err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{
		file: []byte("contenu"), file + ".sig": sig, keyFile: pem.EncodeToMemory(block),
		signers: append([]byte("auditeur "), ssh.MarshalAuthorizedKey(key.PublicKey())...),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(tool, "-Y", "verify", "-f", signers, "-I", "auditeur", "-n", Namespace, "-s", file+".sig")
	cmd.Stdin = strings.NewReader("contenu")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen refuse la signature de Rempart : %v\n%s", err, out)
	}

	if err := os.Remove(file + ".sig"); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(tool, "-Y", "sign", "-f", keyFile, "-n", Namespace, file).CombinedOutput(); err != nil {
		// Sous Windows, ssh-keygen refuse une clé dont les droits sont trop larges.
		t.Skipf("ssh-keygen ne signe pas ici : %v\n%s", err, out)
	}
	theirs, err := os.ReadFile(file + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(theirs, digests(t, "contenu"), []Signer{{Name: "auditeur", Key: key.PublicKey()}}); err != nil {
		t.Fatalf("Rempart refuse la signature de ssh-keygen : %v", err)
	}
}

func FuzzVerify(f *testing.F) {
	key, _ := newKey(f)
	d := digests(f, "preuve")
	sig, err := Sign(key, d)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sig, []byte("a ssh-ed25519 AAAA"))
	f.Fuzz(func(t *testing.T, armored, list []byte) {
		_, _ = ParseSigners(list)
		_, _ = Verify(armored, d, []Signer{{Key: key.PublicKey()}})
	})
}
