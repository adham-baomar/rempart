// internal/cli/latest_test.go
package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
)

func TestAnalyzeLatestPicksNewestByName(t *testing.T) {
	t.Chdir(t.TempDir())
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	const oldName, newName = "rempart-corp.test-20260101-000000.json", "rempart-corp.test-20261229-101500.json"
	// Le plus récent est écrit en premier : la date du fichier ne compte pas.
	for _, n := range []string{newName, oldName} {
		if code, _, errOut := runCollectCLI(t, env, collectortest.New(), "--server", "dc01.corp.test", "-u", "a@corp.test", "-o", n); code != ExitOK {
			t.Fatalf("collect : %s", errOut)
		}
	}
	// Un rapport au nom voisin n'est pas un snapshot.
	if err := os.WriteFile("rempart-rapport.json", []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"analyze", "inspect"} {
		var out, errb bytes.Buffer
		if code := Execute(context.Background(), []string{cmd, "latest"}, &out, &errb); code != ExitOK {
			t.Fatalf("%s : %s", cmd, errb.String())
		}
		if !strings.Contains(errb.String(), "latest : "+newName) || strings.Contains(errb.String(), "périmètres") {
			t.Errorf("%s : %q", cmd, errb.String())
		}
	}
}

func TestLatestWarnsOnSeveralScopesAndFailsWhenEmpty(t *testing.T) {
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	if code := Execute(context.Background(), []string{"analyze", "latest"}, &out, &errb); code != ExitUsage || !strings.Contains(errb.String(), "aucun snapshot") {
		t.Fatalf("code %d : %s", code, errb.String())
	}
	for _, n := range []string{"rempart-a.test-20260101-000000.json", "rempart-foret-b.test-20260201-000000.json.age"} {
		if err := os.WriteFile(n, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var notice bytes.Buffer
	got, err := (&svc.Opener{Notice: &notice}).Resolve("latest")
	if err != nil || got != "rempart-foret-b.test-20260201-000000.json.age" || !strings.Contains(notice.String(), "2 périmètres") {
		t.Fatalf("%q %v %q", got, err, notice.String())
	}
}
