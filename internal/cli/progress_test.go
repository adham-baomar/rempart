// internal/cli/progress_test.go
package cli

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func TestCollectProgressOnTerminal(t *testing.T) {
	old := isTerminalWriter
	isTerminalWriter = func(io.Writer) bool { return true }
	t.Cleanup(func() { isTerminalWriter = old })

	args := func(extra ...string) []string {
		return append([]string{"--server", "dc01.corp.test", "-u", "a@corp.test", "-o", filepath.Join(t.TempDir(), "s.json")}, extra...)
	}
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	code, out, errOut := runCollectCLI(t, env, collectortest.New(), args()...)
	if code != ExitOK {
		t.Fatalf("collect : %s", errOut)
	}
	// La dernière étape porte le numéro total, et la ligne est effacée à la fin.
	for _, want := range []string{"[1/14] connexion au DC", "corp.test [14/14] sites, sauvegarde et DNS"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("%q absent : %q", want, errOut)
		}
	}
	if strings.Contains(errOut, "level=INFO") || !strings.HasSuffix(errOut, "\r") || strings.Contains(out, "[14/14]") {
		t.Errorf("sortie : %q", errOut)
	}

	// Avec --log-level, les journaux restent comme avant.
	_, _, errOut = runCollectCLI(t, env, collectortest.New(), args("--log-level", "info")...)
	if strings.Contains(errOut, "[1/14]") {
		t.Errorf("progression inattendue : %q", errOut)
	}
}
