// internal/cli/inspect_test.go
package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func TestInspectSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snap.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, errOut := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", path); code != ExitOK {
		t.Fatalf("collecte : %d %s", code, errOut)
	}

	var out, errb bytes.Buffer
	code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, []string{"inspect", path})
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errb.String())
	}
	for _, want := range []string{"Domaine corp.test", "CORP-CA", "User", "ACL non lue", "ldap_adcs"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("sortie sans %q :\n%s", want, out.String())
		}
	}

	out.Reset()
	if code := executeApp(context.Background(), &app{stdout: &out, stderr: &errb}, []string{"inspect", path + ".absent"}); code != ExitUsage {
		t.Errorf("fichier absent : code %d", code)
	}
}
