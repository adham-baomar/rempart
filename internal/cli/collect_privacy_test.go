// internal/cli/collect_privacy_test.go

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	"github.com/adham-baomar/rempart/internal/fsutil"
)

// Sur un volume sans ACL, un snapshot en clair est refusé avant toute
// connexion ; --inherit-permissions ou --encrypt-to l'autorisent.
func TestCollectRefusesUnprotectableVolume(t *testing.T) {
	old := canRestrictOutput
	canRestrictOutput = func(string) (bool, error) { return false, nil }
	t.Cleanup(func() { canRestrictOutput = old; fsutil.SetInheritPermissions(false) })

	path := filepath.Join(t.TempDir(), "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	args := []string{"--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", path}

	code, _, errOut := runCollectCLI(t, env, collectortest.New(), args...)
	if code != ExitUsage || !strings.Contains(errOut, "--inherit-permissions") {
		t.Fatalf("code %d : %s", code, errOut)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("aucun fichier ne doit être écrit : %v", err)
	}

	code, _, errOut = runCollectCLI(t, env, collectortest.New(), append(args, "--inherit-permissions")...)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
}
