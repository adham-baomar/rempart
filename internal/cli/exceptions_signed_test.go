// internal/cli/exceptions_signed_test.go
package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func TestAnalyzeSignedExceptions(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", snap); code != ExitOK {
		t.Fatalf("collecte : %s", e)
	}
	exc := filepath.Join(dir, "exceptions.yaml")
	doc := "version: 1\nexceptions:\n  - id: EXC-001\n    rule: RMP-PRIV-006\n    objects: [DnsAdmins]\n" +
		"    justification: test\n    approved_by: RSSI\n    approved_on: 2026-01-01\n    expires: 2026-06-01\n"
	if err := os.WriteFile(exc, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	key, other := filepath.Join(dir, "rssi"), filepath.Join(dir, "autre")
	for _, k := range []string{key, other} {
		if code, _, e := run(t, "keygen", "--sign", "--no-passphrase", "-o", k); code != ExitOK {
			t.Fatalf("keygen : %s", e)
		}
	}
	report := filepath.Join(dir, "r.json")

	// Sans vérification demandée : accepté, et dit non signé.
	code, out, e := analyzeCLI(t, snap, "--exceptions", exc)
	if code != ExitOK || !strings.Contains(out, "exceptions non signées") {
		t.Fatalf("non signées : %d %s %s", code, out, e)
	}
	code, _, e = analyzeCLI(t, snap, "--exceptions", exc, "-o", report)
	if h, _ := readJSONFile(t, report)["provenance"].(map[string]any)["exceptions_sha256"].(string); code != ExitOK || len(h) != 64 {
		t.Fatalf("empreinte des exceptions : %d %q %s", code, h, e)
	}
	// Signature absente.
	code, _, e = analyzeCLI(t, snap, "--exceptions", exc, "--exceptions-signers", key+".pub")
	if code != ExitUsage || !strings.Contains(e, "rempart sign") {
		t.Fatalf("sans .sig : %d %s", code, e)
	}
	if code, _, e := run(t, "sign", "--key", key, exc); code != ExitOK {
		t.Fatalf("sign : %s", e)
	}
	// Signature valide.
	code, out, e = analyzeCLI(t, snap, "--exceptions", exc, "--exceptions-signers", key+".pub", "-o", report)
	if code != ExitOK || !strings.Contains(out, "exceptions signées par ") {
		t.Fatalf("signées : %d %s %s", code, out, e)
	}
	p := readJSONFile(t, report)["provenance"].(map[string]any)
	if p["exceptions_signed_by"] == nil || !strings.HasPrefix(p["exceptions_signer_key"].(string), "SHA256:") {
		t.Errorf("provenance : %v", p)
	}
	// Signataire non autorisé, puis fichier modifié après signature.
	if code, _, e := analyzeCLI(t, snap, "--exceptions", exc, "--exceptions-signers", other+".pub"); code != ExitUsage || !strings.Contains(e, "signature refusée") {
		t.Fatalf("autre clé : %d %s", code, e)
	}
	if err := os.WriteFile(exc, []byte(strings.Replace(doc, "DnsAdmins", "Autre", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := analyzeCLI(t, snap, "--exceptions", exc, "--exceptions-signers", key+".pub"); code != ExitUsage || !strings.Contains(e, "signature refusée") {
		t.Fatalf("modifié : %d %s", code, e)
	}
	// L'option seule est une erreur.
	if code, _, _ := analyzeCLI(t, snap, "--exceptions-signers", key+".pub"); code != ExitUsage {
		t.Errorf("sans --exceptions : %d", code)
	}
}
