// internal/cli/doctor_test.go
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
)

// fakeSysvol simule SYSVOL ; err rend toute lecture impossible.
type fakeSysvol struct{ err error }

func (f fakeSysvol) Open(string) (fs.FS, error) {
	return fstest.MapFS{"gpt.ini": &fstest.MapFile{}}, f.err
}
func (f fakeSysvol) SecurityDescriptor(string, string) ([]byte, error) { return []byte{1}, f.err }

type fakeCAReg struct{ err error }

func (f fakeCAReg) Read(string, string) (*model.CARegistry, error) {
	return &model.CARegistry{}, f.err
}

type fakeDCReg struct{ err error }

func (f fakeDCReg) Read(string) (*model.DCRegistry, error) { return &model.DCRegistry{}, f.err }

func runDoctorCLI(t *testing.T, sess *collectortest.Session, readers func(*collector.Options), args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	a := &app{
		stdout: &out, stderr: &errb, secretSrc: env.source(),
		dialer: func(context.Context, ldapc.Options) (collector.Session, error) {
			return sess, nil
		},
		webProbe:      &adcsweb.Options{Transport: offlineTransport},
		doctorReaders: readers,
	}
	args = append([]string{"doctor", "-o", filepath.Join(t.TempDir(), "s.json")}, args...)
	code := executeApp(context.Background(), a, args)
	return code, out.String(), errb.String()
}

func healthyReaders(o *collector.Options) {
	o.Sysvol.Reader, o.GPOContent.Reader = fakeSysvol{}, fakeSysvol{}
	o.CARegistry.Reader, o.DCRegistry.Reader = fakeCAReg{}, fakeDCReg{}
}

var sspiArgs = []string{"--server", "dc01.corp.test", "--auth", "sspi"}

func TestDoctorHealthy(t *testing.T) {
	sess := collectortest.New()
	code, out, errOut := runDoctorCLI(t, sess, healthyReaders, sspiArgs...)
	if code != ExitOK {
		t.Fatalf("code %d : %s\n%s", code, errOut, out)
	}
	for _, want := range []string{"authentification : sspi", "ACL de SYSVOL", "registre des autorités (distant) : 1 autorité(s) lue(s)",
		"sonde non demandée (--probe pki)", "La collecte peut démarrer"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
	if strings.Contains(out, "ÉCHEC") {
		t.Errorf("échec inattendu :\n%s", out)
	}
	if !sess.Closed {
		t.Error("session non fermée")
	}
}

func TestDoctorReportsFailuresAndImpact(t *testing.T) {
	code, out, errOut := runDoctorCLI(t, collectortest.New(), func(o *collector.Options) {
		healthyReaders(o)
		o.Sysvol.Reader = fakeSysvol{err: errors.New("accès refusé")}
		o.DCRegistry.Reader = fakeDCReg{err: errors.New("service arrêté")}
	}, append(sspiArgs, "--collect-sacl")...)
	if code != ExitError || !strings.Contains(errOut, "3 contrôle(s) en échec") {
		t.Fatalf("code %d, %q\n%s", code, errOut, out)
	}
	for _, want := range []string{"accès refusé", "service arrêté", "SeSecurityPrivilege", "Registre à distance"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
	if !regexp.MustCompile(`service arrêté.*\n\s+[1-9]\d* règle\(s\) non évaluée`).MatchString(out) {
		t.Errorf("impact du registre des DC absent :\n%s", out)
	}
}

// Sans SSPI, ni SYSVOL ni registres : ignorés, pas en échec.
func TestDoctorSkipsWindowsOnlyWithoutSSPI(t *testing.T) {
	code, out, errOut := runDoctorCLI(t, collectortest.New(), nil, "--server", "dc01.corp.test", "-u", "audit@corp.test")
	if code != ExitOK {
		t.Fatalf("code %d : %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "exige --auth sspi (Windows)") || strings.Contains(out, "S3cret!") {
		t.Errorf("sortie :\n%s", out)
	}
}

func TestDoctorBlockedByAuthentication(t *testing.T) {
	sess := collectortest.New()
	sess.BindErr = errors.New("identifiants invalides")
	code, out, _ := runDoctorCLI(t, sess, nil, "--server", "dc01.corp.test", "-u", "audit@corp.test")
	if code != ExitError || !strings.Contains(out, "La collecte ne peut pas démarrer") || strings.Contains(out, "lecture du domaine") {
		t.Fatalf("code %d :\n%s", code, out)
	}
}

func TestDoctorStrictPassiveRefusesProbes(t *testing.T) {
	code, _, errOut := runDoctorCLI(t, collectortest.New(), nil, "--server", "dc01.corp.test", "--strict-passive", "--probe", "pki")
	if code != ExitUsage {
		t.Fatalf("code %d : %s", code, errOut)
	}
}

// Le nombre annoncé est celui des règles que « analyze » ne peut pas évaluer
// faute de source, après la même collecte.
func TestDoctorCountMatchesAnalyze(t *testing.T) {
	args := []string{"--server", "dc01.corp.test", "-u", "audit@corp.test"}
	_, out, _ := runDoctorCLI(t, collectortest.New(), nil, args...)
	m := regexp.MustCompile(`accès, (\d+) règle`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("total absent :\n%s", out)
	}
	predicted, _ := strconv.Atoi(m[1])

	dir := t.TempDir()
	snap, rep := filepath.Join(dir, "s.json"), filepath.Join(dir, "r.json")
	env := &testEnv{env: map[string]string{envPassword: "S3cret!"}}
	if code, _, errOut := runCollectCLI(t, env, collectortest.New(), append(args, "-o", snap)...); code != ExitOK {
		t.Fatalf("collect %d : %s", code, errOut)
	}
	var stdout, stderr bytes.Buffer
	if code := Execute(context.Background(), []string{"analyze", snap, "-o", rep}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("analyze %d : %s", code, stderr.String())
	}
	data, err := os.ReadFile(rep)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Findings []struct {
			Status, Reason string
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range got.Findings {
		// Les autres motifs tiennent aux données (tiering, objet illisible).
		if f.Status == "not_evaluated" && strings.Contains(f.Reason, "collecté") {
			n++
		}
	}
	if n != predicted {
		t.Errorf("doctor annonce %d règle(s), analyze en constate %d faute de source", predicted, n)
	}
}
