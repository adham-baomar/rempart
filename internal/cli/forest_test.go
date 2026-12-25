// internal/cli/forest_test.go
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/adcsweb"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/schemas"
)

// twoDomainForest : corp.test (racine, découverte DNS) et emea.corp.test
// (joint par --domain-server).
func twoDomainForest() (*model.Forest, map[string]*collectortest.Session) {
	f := &model.Forest{RootDomain: "corp.test", FunctionalLevel: 7, Domains: []model.ForestDomain{
		{DNSName: "corp.test", NetBIOSName: "CORP", DN: "DC=corp,DC=test", Root: true, TreeRoot: true,
			DCs: []model.ForestDC{{Host: "dc01.corp.test", GC: true}}},
		{DNSName: "emea.corp.test", NetBIOSName: "EMEA", DN: "DC=emea,DC=corp,DC=test", Parent: "corp.test",
			DCs: []model.ForestDC{{Host: "emeadc1.emea.corp.test"}}},
	}}
	root := collectortest.New()
	root.Forest = f
	emea := collectortest.New()
	emea.Host = "emeadc1.emea.corp.test"
	rd := *emea.RootDSE
	rd.DefaultNamingContext = "DC=emea,DC=corp,DC=test"
	rd.DNSHostName = emea.Host
	emea.RootDSE = &rd
	emea.SID = "S-1-5-21-7-8-9"
	emea.Forest = f
	return f, map[string]*collectortest.Session{"corp.test": root, "emea.corp.test": emea}
}

func forestApp(sessions map[string]*collectortest.Session, servers map[string]*collectortest.Session) (*app, *bytes.Buffer, *bytes.Buffer) {
	var out, errb bytes.Buffer
	a := &app{
		stdout:    &out,
		stderr:    &errb,
		secretSrc: (&testEnv{}).source(),
		dialer: func(_ context.Context, o ldapc.Options) (collector.Session, error) {
			if o.Server != "" {
				if s := servers[o.Server]; s != nil {
					return s, nil
				}
				return nil, errors.New("connexion refusée")
			}
			if s := sessions[o.Domain]; s != nil && o.Domain == "corp.test" {
				return s, nil
			}
			return nil, errors.New("aucun enregistrement SRV")
		},
		webProbe: &adcsweb.Options{Transport: offlineTransport},
	}
	return a, &out, &errb
}

func TestCollectForestInspectAnalyze(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "foret.json")
	_, sessions := twoDomainForest()
	a, out, errb := forestApp(sessions, map[string]*collectortest.Session{"emeadc1.emea.corp.test": sessions["emea.corp.test"]})
	code := executeApp(context.Background(), a, []string{"collect", "--domain", "corp.test", "--auth", "kerberos", "--forest",
		"--domain-server", "EMEA.corp.test=emeadc1.emea.corp.test", "-o", path})
	if code != ExitOK {
		t.Fatalf("code %d : %s\n%s", code, errb.String(), out.String())
	}
	for _, want := range []string{"Collecte de la forêt corp.test terminée", "2 domaine(s) collecté(s) sur 2",
		"domaine       corp.test (CORP)", "domaine       emea.corp.test (CORP)", "Snapshot : " + path} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("résumé sans %q :\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "--forest pour les collecter tous") {
		t.Error("suggestion --forest affichée pendant une collecte de forêt")
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	in, err := model.ReadInput(f)
	f.Close()
	if err != nil || in.Forest == nil || len(in.Forest.Domains) != 2 || in.Forest.Domains[1].Domain.SID.String() != "S-1-5-21-7-8-9" {
		t.Fatalf("relecture : %v %+v", err, in)
	}

	// inspect : tous les domaines, ou un seul avec --domain.
	var iout, ierr bytes.Buffer
	if code := executeApp(context.Background(), &app{stdout: &iout, stderr: &ierr}, []string{"inspect", path}); code != ExitOK {
		t.Fatalf("inspect : %d %s", code, ierr.String())
	}
	for _, want := range []string{"Forêt corp.test", "emea.corp.test", "enfant de corp.test ; collecté", "══════ emea.corp.test ══════", "Domaine emea.corp.test"} {
		if !strings.Contains(iout.String(), want) {
			t.Errorf("inspect sans %q :\n%s", want, iout.String())
		}
	}
	iout.Reset()
	if code := executeApp(context.Background(), &app{stdout: &iout, stderr: &ierr}, []string{"inspect", path, "--domain", "corp.test"}); code != ExitOK ||
		strings.Contains(iout.String(), "Domaine emea.corp.test") || !strings.Contains(iout.String(), "Domaine corp.test") {
		t.Errorf("inspect --domain : %d\n%s", code, iout.String())
	}

	// analyze : un domaine du fichier de forêt.
	code, aout, aerr := analyzeCLI(t, path, "--domain", "emea.corp.test", "--format", "json")
	if code != ExitOK || !strings.Contains(aout, `"emea.corp.test"`) {
		t.Errorf("analyze --domain : %d %s", code, aerr)
	}
	// Collecte de forêt complète : les règles inter-domaines sont évaluées.
	var rep struct {
		Findings []struct {
			RuleID string `json:"rule_id"`
			Status string `json:"status"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(aout), &rep); err != nil {
		t.Fatal(err)
	}
	status := map[string]string{}
	for _, f := range rep.Findings {
		status[f.RuleID] = f.Status
	}
	for _, id := range []string{"RMP-PRIV-011", "RMP-PRIV-012", "RMP-PRIV-013", "RMP-ACL-021"} {
		if status[id] != "pass" {
			t.Errorf("%s : statut %q, conforme attendu", id, status[id])
		}
	}
	// analyze sans --domain : toute la forêt.
	jsonOut, htmlOut, csvOut := filepath.Join(dir, "foret-rapport.json"), filepath.Join(dir, "foret.html"), filepath.Join(dir, "foret.csv")
	code, aout, aerr = analyzeCLI(t, path, "-o", jsonOut, "--html", htmlOut, "--csv", csvOut)
	if code != ExitOK {
		t.Fatalf("analyze de forêt : %d %s", code, aerr)
	}
	for _, want := range []string{"Forêt corp.test : score ", "domaine le plus faible", "══════ emea.corp.test ══════",
		"Domaine emea.corp.test, collecté le", "règle(s) conforme(s) non détaillée(s)", "Rapport JSON : " + jsonOut, "Rapport HTML : " + htmlOut} {
		if !strings.Contains(aout, want) {
			t.Errorf("analyze de forêt sans %q :\n%s", want, aout)
		}
	}
	if strings.Contains(aout, "[conforme]") {
		t.Error("règles conformes détaillées dans la sortie de forêt")
	}
	if h, _ := os.ReadFile(htmlOut); !strings.Contains(string(h), "forêt corp.test") {
		t.Error("rapport HTML de forêt absent")
	}
	// Traçabilité : un seul bloc pour la forêt, conforme au schéma.
	if h, _ := os.ReadFile(htmlOut); strings.Count(string(h), "Traçabilité de la preuve") != 1 {
		t.Error("bloc de traçabilité absent ou répété")
	}
	validateSchema(t, schemas.ForestReportSchemaURL, jsonOut)
	code, _, aerr = analyzeCLI(t, path, "--tier1-ou", "OU=T1,DC=corp,DC=test")
	if code != ExitUsage || !strings.Contains(aerr, "--domain") {
		t.Errorf("--tier1-ou sans --domain : %d %s", code, aerr)
	}

	// diff de deux rapports de forêt, puis forêt contre domaine.
	code, dout, derr := diffCLI(t, jsonOut, jsonOut, "--fail-on-regression")
	if code != ExitOK || !strings.Contains(dout, "Forêt corp.test") || !strings.Contains(dout, "══════ emea.corp.test ══════") {
		t.Errorf("diff de forêt : %d %s\n%s", code, derr, dout)
	}
	domOut := filepath.Join(dir, "dom.json")
	if code, _, aerr := analyzeCLI(t, path, "--domain", "corp.test", "-o", domOut); code != ExitOK {
		t.Fatalf("%d %s", code, aerr)
	}
	code, _, derr = diffCLI(t, jsonOut, domOut)
	if code != ExitUsage || !strings.Contains(derr, "rapport de forêt") {
		t.Errorf("diff forêt / domaine : %d %s", code, derr)
	}
	code, _, aerr = analyzeCLI(t, path, "--domain", "apac.corp.test")
	if code != ExitUsage || !strings.Contains(aerr, "absent") {
		t.Errorf("analyze domaine absent : %d %s", code, aerr)
	}
}

func TestCollectForestDefaultNameAndPartial(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	_, sessions := twoDomainForest()
	// emea injoignable : fichier écrit quand même, code d'erreur.
	a, out, errb := forestApp(sessions, nil)
	code := executeApp(context.Background(), a, []string{"collect", "--domain", "corp.test", "--auth", "kerberos", "--forest"})
	if code == ExitOK {
		t.Fatalf("collecte partielle acceptée : %s", out.String())
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "rempart-foret-corp.test-*.json"))
	if len(matches) != 1 {
		t.Fatalf("fichier par défaut : %v / %s", matches, errb.String())
	}
	if !strings.Contains(out.String(), "1 domaine(s) collecté(s) sur 2") || !strings.Contains(out.String(), "✗ emea.corp.test : aucun DC joignable") {
		t.Errorf("résumé :\n%s", out.String())
	}
}

func TestCollectSingleDomainSuggestsForest(t *testing.T) {
	_, sessions := twoDomainForest()
	path := filepath.Join(t.TempDir(), "s.json")
	code, out, errOut := runCollectCLI(t, &testEnv{}, sessions["corp.test"], "--domain", "corp.test", "--auth", "kerberos", "-o", path)
	if code != ExitOK || !strings.Contains(out, "forêt         racine corp.test, 2 domaines (corp.test, emea.corp.test) : --forest pour les collecter tous") {
		t.Errorf("%d %s\n%s", code, errOut, out)
	}
	code, out, _ = runCollectCLI(t, &testEnv{}, collectortest.New(), "--domain", "corp.test", "--auth", "kerberos", "-o", path, "--force")
	if code != ExitOK || !strings.Contains(out, "forêt         racine corp.test, 1 domaine\n") {
		t.Errorf("forêt d'un domaine : %s", out)
	}
}

func TestParseDomainServers(t *testing.T) {
	m, err := parseDomainServers([]string{"EMEA.corp.test.=dc1:636", " apac.corp.test = 10.0.0.5 "})
	if err != nil || m["emea.corp.test"] != "dc1:636" || m["apac.corp.test"] != "10.0.0.5" {
		t.Errorf("%v %v", m, err)
	}
	for _, bad := range [][]string{{"emea"}, {"=dc"}, {"emea="}, {"a=b", "A=c"}} {
		if _, err := parseDomainServers(bad); err == nil {
			t.Errorf("%v accepté", bad)
		}
	}
	code, _, errOut := runCollectCLI(t, &testEnv{}, collectortest.New(), "--domain", "corp.test", "--domain-server", "a=b")
	if code != ExitUsage || !strings.Contains(errOut, "--forest") {
		t.Errorf("--domain-server sans --forest : %d %s", code, errOut)
	}
}
