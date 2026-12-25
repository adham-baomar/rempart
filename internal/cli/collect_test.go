// internal/cli/collect_test.go
package cli

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
)

type testEnv struct {
	env      map[string]string
	stdin    string
	terminal bool
	typed    string
	prompted bool
}

func (e *testEnv) source() *secretSource {
	return &secretSource{
		getenv:     func(k string) string { return e.env[k] },
		stdin:      strings.NewReader(e.stdin),
		isTerminal: func() bool { return e.terminal },
		readSecret: func(string) (string, error) { e.prompted = true; return e.typed, nil },
	}
}

// offlineTransport refuse toute connexion : la sonde d'inscription web ne
// sort pas du test.
func offlineTransport(bool) *http.Transport {
	return &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("réseau désactivé (test)")
	}}
}

func runCollectCLI(t *testing.T, env *testEnv, sess *collectortest.Session, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	a := &app{
		stdout:    &out,
		stderr:    &errb,
		secretSrc: env.source(),
		dialer: func(context.Context, ldapc.Options) (collector.Session, error) {
			return sess, nil
		},
		webProbe: &adcsweb.Options{Transport: offlineTransport},
	}
	code := executeApp(context.Background(), a, append([]string{"collect"}, args...))
	return code, out.String(), errb.String()
}

func TestCollectWritesSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snap.json")
	sess := collectortest.New()
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}

	code, out, errOut := runCollectCLI(t, env, sess, "--server", "dc01.corp.test", "-u", "audit@corp.test", "-o", path)
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
	if sess.LastCred.Password != "S3cret!" || sess.LastCred.Username != "audit@corp.test" || env.prompted {
		t.Errorf("identifiants transmis : %+v", sess.LastCred)
	}
	if !strings.Contains(out, "2 utilisateurs, 1 groupes, 1 ordinateurs") || !strings.Contains(out, path) {
		t.Errorf("résumé : %s", out)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := model.ReadSnapshot(f)
	// Fermé avant l'écrasement plus bas : sous Windows, un fichier ouvert ne
	// peut pas être remplacé.
	f.Close()
	if err != nil || snap.Domain.NetBIOSName != "CORP" {
		t.Fatalf("snapshot relu : %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
			t.Errorf("droits du snapshot : %v", st.Mode().Perm())
		}
	}
	// Le mot de passe ne doit jamais apparaître dans le snapshot.
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("S3cret!")) {
		t.Fatal("mot de passe présent dans le snapshot")
	}
	// Pas de fichier temporaire résiduel.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("fichiers dans le dossier : %d", len(entries))
	}

	// Fichier existant sans --force : refus ; avec --force : écrasé.
	if code, _, _ := runCollectCLI(t, env, collectortest.New(), "--server", "dc01", "-u", "audit", "-o", path); code != ExitUsage {
		t.Errorf("écrasement sans --force : code %d", code)
	}
	if code, _, e := runCollectCLI(t, env, collectortest.New(), "--server", "dc01", "-u", "audit", "-o", path, "--force"); code != ExitOK {
		t.Errorf("--force : code %d (%s)", code, e)
	}
}

func TestCollectDefaultFileNameAndNoACL(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	sess := collectortest.New()
	code, out, errOut := runCollectCLI(t, &testEnv{}, sess, "--domain", "corp.test", "--auth", "kerberos", "--no-acl", "--probe", "web,pki")
	if code != ExitOK {
		t.Fatalf("code %d : %s", code, errOut)
	}
	if sess.LastOptions.SecurityDescriptors {
		t.Error("--no-acl ignoré")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "rempart-corp.test-*.json"))
	if len(matches) != 1 || !strings.Contains(out, "inscription web 2 point(s) sondé(s), 0 joignable(s)\n  approbations  1\n  PSO           1\n  silos         0 silo(s), 0 stratégie(s) d'authentification\n  sondes        web, pki (non émises : rpc)\n  sources       ldap, ldap_schema, ldap_msa, ldap_dmsa, ldap_pwdmeta, ldap_adcs, ldap_cdp, ldap_containers, ldap_trusts, ldap_forest, ldap_authn, ldap_pso, ldap_sites, ldap_backup, ldap_rodc, ldap_dns, ldap_certmap, http_pki, http_ca\n") ||
		!strings.Contains(out, "  CRL           0 de base, 0 delta (annuaire, CN=CDP)\n") {
		t.Errorf("fichier par défaut : %v / %s", matches, out)
	}
}

func TestCollectUsageErrors(t *testing.T) {
	cases := [][]string{
		{}, // ni domaine ni serveur
		{"--domain", "corp.test", "--transport", "ldapx"},
		{"--domain", "corp.test", "--auth", "digest"},
		{"--domain", "corp.test", "--page-size", "0"},
		{"--domain", "corp.test", "--insecure-skip-verify", "--ca-file", "ca.pem"},
		{"--domain", "corp.test", "--password", "x"},               // option inexistante, volontairement
		{"--domain", "corp.test", "-u", "audit", "--auth", "ntlm"}, // mot de passe requis hors terminal
	}
	for _, args := range cases {
		if code, _, errOut := runCollectCLI(t, &testEnv{}, collectortest.New(), args...); code != ExitUsage {
			t.Errorf("%v : code %d (%s)", args, code, errOut)
		}
	}
}

func TestCollectBlockingErrorExitCode(t *testing.T) {
	sess := collectortest.New()
	sess.BindErr = context.DeadlineExceeded
	dir := t.TempDir()
	code, _, _ := runCollectCLI(t, &testEnv{}, sess, "--domain", "corp.test", "-o", filepath.Join(dir, "x.json"))
	if code != ExitError {
		t.Errorf("code %d ; attendu %d", code, ExitError)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Error("aucun fichier ne doit être écrit après une erreur bloquante")
	}
}

func TestResolveSecrets(t *testing.T) {
	// Saisie masquée au terminal.
	env := &testEnv{terminal: true, typed: "tapé"}
	cred := ldapc.Credentials{Method: ldapc.AuthNTLM, Username: "audit"}
	if err := resolveSecrets(&cred, false, *env.source()); err != nil || cred.Password != "tapé" || !env.prompted {
		t.Errorf("saisie : %+v, %v", cred, err)
	}
	// --password-stdin.
	env = &testEnv{stdin: "depuis-stdin\r\nreste"}
	cred = ldapc.Credentials{Method: ldapc.AuthSimple, Username: "audit"}
	if err := resolveSecrets(&cred, true, *env.source()); err != nil || cred.Password != "depuis-stdin" {
		t.Errorf("stdin : %q, %v", cred.Password, err)
	}
	// --password-stdin + RMP_PASSWORD : ambigu, refusé.
	env = &testEnv{env: map[string]string{envPassword: "x"}, stdin: "y\n"}
	if err := resolveSecrets(&ldapc.Credentials{Username: "a"}, true, *env.source()); err == nil {
		t.Error("double source acceptée")
	}
	// Hash NT par l'environnement : pas de saisie.
	env = &testEnv{env: map[string]string{envNTHash: " aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0 "}}
	cred = ldapc.Credentials{Method: ldapc.AuthNTLM, Username: "audit"}
	if err := resolveSecrets(&cred, false, *env.source()); err != nil || !strings.HasSuffix(cred.NTHash, "089c0") || env.prompted {
		t.Errorf("hash NT : %+v, %v", cred, err)
	}
}

func TestNeedsPassword(t *testing.T) {
	cases := []struct {
		cred ldapc.Credentials
		want bool
	}{
		{ldapc.Credentials{}, false},
		{ldapc.Credentials{Username: "a", Method: ldapc.AuthSSPI}, false},
		{ldapc.Credentials{Username: "a", Method: ldapc.AuthKerberos, Keytab: "k"}, false},
		{ldapc.Credentials{Username: "a", Method: ldapc.AuthKerberos}, true},
		{ldapc.Credentials{Username: "a", Method: ldapc.AuthNTLM}, true},
		{ldapc.Credentials{Username: "a", Method: ldapc.AuthNTLM, NTHash: "h"}, false},
	}
	for _, c := range cases {
		if got := needsPassword(c.cred); got != c.want {
			t.Errorf("%+v : %v", c.cred, got)
		}
	}
}
