// internal/cli/root_test.go
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = Execute(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionText(t *testing.T) {
	code, out, _ := run(t, "version")
	if code != ExitOK {
		t.Fatalf("code = %d, attendu %d", code, ExitOK)
	}
	if !strings.HasPrefix(out, "rempart ") {
		t.Fatalf("sortie inattendue : %q", out)
	}
}

func TestVersionJSON(t *testing.T) {
	code, out, _ := run(t, "version", "--json")
	if code != ExitOK {
		t.Fatalf("code = %d", code)
	}
	var bi BuildInfo
	if err := json.Unmarshal([]byte(out), &bi); err != nil {
		t.Fatalf("JSON invalide : %v\n%s", err, out)
	}
	if bi.Version == "" || bi.GoVersion == "" || bi.Platform == "" {
		t.Fatalf("champs manquants : %+v", bi)
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"--log-level", "bavard", "version"},
		{"--log-format", "xml", "version"},
		{"commande-inconnue"},
		{"version", "--option-inconnue"},
		{"version", "argument-en-trop"},
	}
	for _, args := range cases {
		code, _, errOut := run(t, args...)
		if code != ExitUsage {
			t.Errorf("%v : code = %d, attendu %d (stderr : %s)", args, code, ExitUsage, errOut)
		}
	}
}

func TestCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	if code := Execute(ctx, []string{"version"}, &out, &errb); code != ExitInterrupted && code != ExitOK {
		t.Fatalf("code = %d", code)
	}
}
