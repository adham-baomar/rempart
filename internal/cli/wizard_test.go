// internal/cli/wizard_test.go
package cli

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
)

func setWizardOS(t *testing.T, goos string) {
	t.Helper()
	old := wizardGOOS
	wizardGOOS = goos
	t.Cleanup(func() { wizardGOOS = old })
}

// runWizardCLI répond aux questions avec answers, une ligne par question.
func runWizardCLI(t *testing.T, sess *collectortest.Session, answers ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := &testEnv{env: map[string]string{envPassword: "S3cret!", "USERDNSDOMAIN": "CORP.TEST"}, terminal: true,
		stdin: strings.Join(answers, "\n") + "\n"}
	src := env.source()
	a := &app{stdout: &out, stderr: &errb, secretSrc: src,
		dialer: func(context.Context, ldapc.Options) (collector.Session, error) { return sess, nil }}
	code := executeApp(context.Background(), a, []string{"wizard"})
	return code, out.String(), errb.String()
}

func files(t *testing.T) []string {
	t.Helper()
	names, err := fs.Glob(os.DirFS("."), "*")
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// Audit complet sous Linux : doctor, collect et analyze s'enchaînent.
func TestWizardAudit(t *testing.T) {
	setWizardOS(t, "linux")
	t.Chdir(t.TempDir())
	code, out, errOut := runWizardCLI(t, collectortest.New(),
		"1",               // auditer
		"",                // domaine proposé
		"1",               // Kerberos
		"audit@corp.test", // compte
		"",                // pas de keytab
		"n",               // forêt
		"1",               // aucune sonde
		"n",               // SACL
		"n",               // chiffrement
		"",                // doctor : oui
		"",                // rapport.html
		"brk a, brk-b",    // comptes de secours
		"n",               // UO
		"",                // lancer
	)
	if code != ExitOK {
		t.Fatalf("code %d : %s\n%s", code, errOut, out)
	}
	for _, want := range []string{
		"  rempart doctor --domain corp.test --auth kerberos -u audit@corp.test\n",
		"  rempart collect --domain corp.test --auth kerberos -u audit@corp.test\n",
		"  rempart analyze latest --html rapport.html --emergency-account 'brk a' --emergency-account brk-b\n",
		"== doctor ==", "== collect ==", "== analyze ==", "Score ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
	if strings.Contains(out+errOut, "S3cret!") {
		t.Error("mot de passe affiché")
	}
	if got := files(t); len(got) != 2 || got[0] != "rapport.html" {
		t.Errorf("fichiers : %v (aucune réponse ne doit être enregistrée)", got)
	}
}

// Sous Windows avec sspi : aucune question de compte ; « n » ne lance rien.
func TestWizardPrintsWithoutRunning(t *testing.T) {
	setWizardOS(t, "windows")
	t.Chdir(t.TempDir())
	code, out, errOut := runWizardCLI(t, collectortest.New(),
		"1", "corp.test", "1", "n", "3", "o", "n", "n", "", "", "o", "", "OU=T1,OU=Admin,DC=corp,DC=test", "", "n")
	if code != ExitOK {
		t.Fatalf("code %d : %s\n%s", code, errOut, out)
	}
	for _, want := range []string{
		`  .\rempart.exe collect --domain corp.test --auth sspi --probe all --collect-sacl` + "\n",
		`  .\rempart.exe analyze latest --html rapport.html --tier1-ou OU=T1,OU=Admin,DC=corp,DC=test` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
	if strings.Contains(out, "Compte d'audit") || strings.Contains(out, "==") || len(files(t)) != 0 {
		t.Errorf("sortie :\n%s", out)
	}
}

// Avec chiffrement, l'analyse n'est pas lancée sur ce poste.
func TestWizardEncryptedSkipsAnalyze(t *testing.T) {
	setWizardOS(t, "linux")
	t.Chdir(t.TempDir())
	var out, errb bytes.Buffer
	if code := Execute(context.Background(), []string{"keygen", "-o", "cle.txt", "--no-passphrase"}, &out, &errb); code != ExitOK {
		t.Fatalf("keygen : %s", errb.String())
	}
	code, text, errOut := runWizardCLI(t, collectortest.New(),
		"1", "corp.test", "1", "audit@corp.test", "", "n", "1", "n", "o", "absent.pub", "cle.txt.pub", "n", "")
	if code != ExitOK {
		t.Fatalf("code %d : %s\n%s", code, errOut, text)
	}
	if !strings.Contains(text, "Clé illisible") || !strings.Contains(text, "ce poste ne peut pas le relire") || strings.Contains(text, "== analyze ==") {
		t.Errorf("sortie :\n%s", text)
	}
}

func TestWizardFailedDoctorAsksBeforeContinuing(t *testing.T) {
	setWizardOS(t, "linux")
	t.Chdir(t.TempDir())
	sess := collectortest.New()
	sess.PSOErr = os.ErrPermission
	code, out, _ := runWizardCLI(t, sess,
		"1", "corp.test", "1", "audit@corp.test", "", "n", "1", "n", "n", "", "", "", "n", "", "n")
	if code != ExitError || !strings.Contains(out, "Continuer quand même ?") || strings.Contains(out, "== collect ==") {
		t.Fatalf("code %d :\n%s", code, out)
	}
}

func TestWizardNeedsTerminalAndStopsOnEOF(t *testing.T) {
	var out, errb bytes.Buffer
	a := &app{stdout: &out, stderr: &errb, secretSrc: (&testEnv{}).source()}
	if code := executeApp(context.Background(), a, []string{"wizard"}); code != ExitUsage || !strings.Contains(errb.String(), "terminal") {
		t.Fatalf("code %d : %s", code, errb.String())
	}
	setWizardOS(t, "linux")
	code, _, errOut := runWizardCLI(t, collectortest.New(), "1")
	if code != ExitUsage || !strings.Contains(errOut, "abandonné") {
		t.Fatalf("code %d : %s", code, errOut)
	}
}

func TestCommandLineQuoting(t *testing.T) {
	setWizardOS(t, "windows")
	if got, want := commandLine([]string{"analyze", "l'ex é.json", "@x", `CORP\brk`}), `.\rempart.exe analyze 'l''ex é.json' '@x' CORP\brk`; got != want {
		t.Errorf("windows : %s", got)
	}
	setWizardOS(t, "linux")
	if got, want := commandLine([]string{"analyze", "l'x", `CORP\brk`, "$(id)"}), `rempart analyze 'l'\''x' 'CORP\brk' '$(id)'`; got != want {
		t.Errorf("unix : %s", got)
	}
}
