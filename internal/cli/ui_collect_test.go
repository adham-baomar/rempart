// internal/cli/ui_collect_test.go

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/ui"
)

func uiTestCollector(sess *collectortest.Session) *uiCollector {
	return &uiCollector{a: &app{dialer: func(context.Context, ldapc.Options) (collector.Session, error) { return sess, nil }}}
}

// Aucun secret de l'environnement ne doit servir depuis le navigateur.
func TestCollecteInterfaceSansSecret(t *testing.T) {
	t.Setenv(envPassword, "secret-interdit")
	t.Setenv(envNTHash, "00112233445566778899aabbccddeeff")
	_, opts, err := uiTestCollector(collectortest.New()).options(ui.CollectRequest{Domain: "lab.test", Auth: "kerberos"})
	if err != nil {
		t.Fatal(err)
	}
	c := opts.Credentials
	if c.Password != "" || c.NTHash != "" || c.Username != "" || opts.LDAP.TLS.InsecureSkipVerify || opts.RPCCoercion.Enabled || opts.PKIHTTP.Enabled {
		t.Errorf("options : %+v", c)
	}
}

func TestCollecteInterfaceEcritLeSnapshot(t *testing.T) {
	dir := t.TempDir()
	var steps int
	name, summary, err := uiTestCollector(collectortest.New()).Collect(context.Background(),
		ui.CollectRequest{Domain: "lab.test", Auth: "kerberos"}, dir,
		func(collector.Step) { steps++ }, func(string) {})
	if err != nil || steps == 0 || !strings.Contains(summary, "Snapshot : ") {
		t.Fatalf("collecte : %v, %d étapes, %q", err, steps, summary)
	}
	f, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in, err := model.ReadInput(f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := in.Select(""); err != nil {
		t.Errorf("snapshot illisible : %v", err)
	}
}

func TestCollecteInterfaceAnnulee(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	name, _, err := uiTestCollector(collectortest.New()).Collect(ctx,
		ui.CollectRequest{Domain: "lab.test", Auth: "kerberos"}, dir,
		func(collector.Step) { cancel() }, func(string) {})
	files, _ := os.ReadDir(dir)
	if !errors.Is(err, context.Canceled) || name != "" || len(files) != 0 {
		t.Errorf("annulation : %v, %q, %d fichier(s)", err, name, len(files))
	}
}
