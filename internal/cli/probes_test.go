// internal/cli/probes_test.go

package cli

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
)

func TestSelectProbes(t *testing.T) {
	cases := []struct {
		flags collectFlags
		want  probeSet
		bad   bool
	}{
		{flags: collectFlags{}},
		{flags: collectFlags{strictPassive: true}},
		{flags: collectFlags{probes: []string{"web", "PKI"}}, want: probeSet{web: true, pki: true}},
		{flags: collectFlags{probes: []string{"all"}}, want: probeSet{web: true, pki: true, rpc: true}},
		{flags: collectFlags{probes: []string{"all"}, noWebEnroll: true, noPKIHTTP: true}, want: probeSet{rpc: true}},
		{flags: collectFlags{rpcProbe: true}, want: probeSet{rpc: true}},
		{flags: collectFlags{probes: []string{"ldap"}}, bad: true},
		{flags: collectFlags{probes: []string{"web"}, strictPassive: true}, bad: true},
		{flags: collectFlags{rpcProbe: true, strictPassive: true}, bad: true},
	}
	for _, c := range cases {
		got, err := c.flags.selectProbes()
		if (err != nil) != c.bad || (!c.bad && got != c.want) {
			t.Errorf("%+v : %+v, %v", c.flags, got, err)
		}
	}
}

// Sans --probe, aucune requête HTTP ne doit partir, alors que le domaine
// simulé publie une autorité d'entreprise et ses points d'inscription web.
func TestCollectSendsNoProbeByDefault(t *testing.T) {
	for _, args := range [][]string{nil, {"--strict-passive"}, {"--probe", "web"}} {
		var requests int
		path := filepath.Join(t.TempDir(), "snap.json")
		a := &app{
			stdout: &discard{}, stderr: &discard{},
			secretSrc: (&testEnv{env: map[string]string{envPassword: "S3cret!"}}).source(),
			dialer: func(context.Context, ldapc.Options) (collector.Session, error) {
				return collectortest.New(), nil
			},
			webProbe: &adcsweb.Options{Transport: func(bool) *http.Transport {
				return &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
					requests++
					return nil, net.ErrClosed
				}}
			}},
		}
		full := append([]string{"collect", "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", path}, args...)
		if code := executeApp(context.Background(), a, full); code != ExitOK {
			t.Fatalf("%v : code %d", args, code)
		}
		snap := readSnapshotFile(t, path)
		probing := slices.Contains(args, "web")
		if (requests > 0) != probing || snap.Meta.HasSource(model.SourceHTTPCA) != probing || snap.Meta.HasSource(model.SourceHTTPPKI) {
			t.Errorf("%v : %d requête(s), sources %v", args, requests, snap.Meta.Sources)
		}
		want := []string{}
		if probing {
			want = []string{"web"}
		}
		if snap.Meta.Probes == nil || !slices.Equal(snap.Meta.Probes, want) {
			t.Errorf("%v : sondes enregistrées %v", args, snap.Meta.Probes)
		}
	}
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

func readSnapshotFile(t *testing.T, path string) *model.Snapshot {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	snap, err := model.ReadSnapshot(f)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}
