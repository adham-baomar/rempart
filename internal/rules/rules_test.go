// internal/rules/rules_test.go
package rules

import (
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
)

func builtinRule(t *testing.T, id string) []byte {
	t.Helper()
	paths := map[string]string{
		"RMP-KRB-001": "../../rules/ad/kerberos/RMP-KRB-001.yaml",
		"RMP-PKI-001": "../../rules/adcs/templates/RMP-PKI-001.yaml",
	}
	b, err := os.ReadFile(paths[id])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLoadBuiltin(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < len(rs); i++ {
		if rs[i-1].ID >= rs[i].ID {
			t.Fatalf("règles non triées : %s, %s", rs[i-1].ID, rs[i].ID)
		}
	}
	krb, pki := byID(t, rs, "RMP-KRB-001"), byID(t, rs, "RMP-PKI-001")
	if krb.Source != "builtin:ad/kerberos/RMP-KRB-001.yaml" || krb.Saturation != 3 || pki.Target.Collection != "cert_templates" {
		t.Errorf("règle KRB : %+v", krb)
	}
	if _, err := NewEngine(rs); err != nil {
		t.Fatalf("les règles intégrées doivent compiler : %v", err)
	}
}

func TestLoadExternalOverrideAndErrors(t *testing.T) {
	krb := builtinRule(t, "RMP-KRB-001")
	override := strings.Replace(string(krb), "revision: 1", "revision: 7", 1)

	rs, err := Load(fstest.MapFS{"custom/krb.yaml": {Data: []byte(override)}, "README.md": {Data: []byte("ignoré")}})
	if err != nil {
		t.Fatal(err)
	}
	if r := byID(t, rs, "RMP-KRB-001"); r.Revision != 7 || r.Source != "custom/krb.yaml" {
		t.Errorf("la règle externe doit remplacer la règle intégrée : %+v", r.Source)
	}

	bad := strings.Replace(string(krb), "id: RMP-KRB-001", "id: KRB-1", 1)
	bad = strings.Replace(bad, "severity: critical", "severity: urgent", 1)
	_, err = Load(fstest.MapFS{
		"a.yaml":   {Data: []byte(bad)},
		"b.yml":    {Data: []byte("id: [")},
		"c.yaml":   {Data: []byte(override)},
		"d/c.yaml": {Data: []byte(override)},
	})
	var le *LoadError
	if !errors.As(err, &le) || len(le.Problems) != 3 {
		t.Fatalf("trois problèmes attendus : %v", err)
	}
	msg := err.Error()
	for _, want := range []string{"a.yaml", "/id", "/severity", "b.yml", "YAML invalide", "déjà défini"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message sans %q :\n%s", want, msg)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := *byID(t, rs, "RMP-KRB-001")
	r.Condition.Where = "obj.enabled && obj.nonExistent"
	if _, err := Compile(&r); err == nil || !strings.Contains(err.Error(), "condition invalide") {
		t.Errorf("champ inconnu dans la condition : %v", err)
	}
	r = *byID(t, rs, "RMP-KRB-001")
	r.Evidence.Fields = []string{"sAMAccountName", "typo"}
	if _, err := Compile(&r); err == nil || !strings.Contains(err.Error(), `"typo"`) {
		t.Errorf("champ de preuve inconnu : %v", err)
	}
	r = *byID(t, rs, "RMP-KRB-001")
	r.Condition.Where = "obj.rid + 1"
	if _, err := Compile(&r); err == nil {
		t.Error("une condition non booléenne doit être refusée")
	}
}

func lowPriv(name string) *enrich.Principal {
	return &enrich.Principal{Name: name, LowPrivileged: true}
}

// byID renvoie une règle chargée par son identifiant.
func byID(t *testing.T, rs []*Rule, id string) *Rule {
	t.Helper()
	for _, r := range rs {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("règle %s absente", id)
	return nil
}

func testData() (*model.Snapshot, *enrich.Result) {
	snap := &model.Snapshot{Meta: model.Meta{Sources: []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPADCS}}}
	user := func(name string, rid uint32, spns []string, priv bool) enrich.User {
		return enrich.User{Account: enrich.Account{
			SAMAccountName: name, DistinguishedName: "CN=" + name, RID: rid, Enabled: true,
			ServicePrincipalNames: spns, Privileged: priv, PrivilegedVia: []string{"Domain Admins"},
			PasswordAgeDays: 900, RC4Allowed: true,
		}}
	}
	gmsa := user("gmsa_sql$", 1300, []string{"MSSQLSvc/x"}, true)
	gmsa.IsManagedServiceAccount = true
	esc1 := enrich.Template{
		Name: "VPNUser", DistinguishedName: "CN=VPNUser", SchemaVersion: 2, Published: true, PublishedBy: []string{"CORP-CA"},
		CertificateNameFlag: model.CertNameEnrolleeSuppliesSubject, EffectiveEKUs: []string{model.EKUClientAuth},
		EnrollmentRights: []enrich.TrusteeRights{{Principal: lowPriv("Domain Users"), Enroll: true}},
		LowPrivEnrollers: []string{"Domain Users"},
	}
	approval := esc1
	approval.Name, approval.EnrollmentFlag = "Approved", model.EnrollPendAllRequests
	noEKU := esc1
	noEKU.Name, noEKU.EffectiveEKUs = "AnyUse", []string{}
	serverOnly := esc1
	serverOnly.Name, serverOnly.EffectiveEKUs = "WebServer", []string{model.EKUServerAuth}
	adminsOnly := esc1
	adminsOnly.Name = "AdminsOnly"
	adminsOnly.EnrollmentRights = []enrich.TrusteeRights{{Principal: &enrich.Principal{Name: "Domain Admins", Privileged: true}, Enroll: true}}

	return snap, &enrich.Result{
		Users: []enrich.User{
			user("svc_sql", 1104, []string{"MSSQLSvc/sql01:1433", "MSSQLSvc/sql01"}, true),
			user("krbtgt", 502, []string{"kadmin/changepw"}, true),
			user("svc_web", 1105, []string{"HTTP/web01"}, false),
			gmsa,
		},
		Templates: []enrich.Template{esc1, approval, noEKU, serverOnly, adminsOnly},
	}
}

func run(t *testing.T, id string, snap *model.Snapshot, er *enrich.Result) Finding {
	t.Helper()
	rs, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range e.Run(snap, er) {
		if f.RuleID == id {
			return f
		}
	}
	t.Fatalf("règle %s absente", id)
	return Finding{}
}

func TestEvaluateKerberoasting(t *testing.T) {
	snap, er := testData()
	f := run(t, "RMP-KRB-001", snap, er)
	if f.Status != StatusFail || f.Checked != 4 || len(f.Matches) != 1 || f.Matches[0].Object != "svc_sql" {
		t.Fatalf("résultat : %+v", f)
	}
	want := "svc_sql : 2 SPN (MSSQLSvc/sql01:1433, MSSQLSvc/sql01),\nprivilégié via Domain Admins, mot de passe âgé de 900 jours, RC4 accepté."
	if got := f.Matches[0].Message; got != strings.ReplaceAll(want, "\n", " ") && got != want {
		t.Errorf("message :\n%q", got)
	}
	if f.Matches[0].Fields["passwordAgeDays"] != 900 || !f.Matches[0].Tier0 {
		t.Errorf("champs : %v", f.Matches[0].Fields)
	}
}

func TestEvaluateESC1(t *testing.T) {
	snap, er := testData()
	f := run(t, "RMP-PKI-001", snap, er)
	if f.Status != StatusFail || len(f.Matches) != 2 {
		t.Fatalf("ESC1 attendu sur VPNUser et AnyUse : %+v", f.Matches)
	}
	if f.Matches[0].Object != "AnyUse" || f.Matches[1].Object != "VPNUser" {
		t.Errorf("objets : %s, %s", f.Matches[0].Object, f.Matches[1].Object)
	}
	if !strings.Contains(f.Matches[0].Message, "aucun (tout usage)") ||
		!strings.Contains(f.Matches[1].Message, "publié par CORP-CA") ||
		!strings.Contains(f.Matches[1].Message, "inscription ouverte à Domain Users") {
		t.Errorf("messages :\n%s\n%s", f.Matches[0].Message, f.Matches[1].Message)
	}
}

func TestNotEvaluatedAndPass(t *testing.T) {
	snap, er := testData()
	snap.Meta.Sources = []string{model.SourceLDAP}
	if f := run(t, "RMP-PKI-001", snap, er); f.Status != StatusNotEvaluated || !strings.Contains(f.Reason, "ldap_sd, ldap_adcs") {
		t.Errorf("source manquante : %+v", f)
	}
	er.Users = er.Users[1:]
	if f := run(t, "RMP-KRB-001", snap, er); f.Status != StatusPass || len(f.Matches) != 0 {
		t.Errorf("conforme attendu : %+v", f)
	}

	rs, _ := Load(nil)
	r := *byID(t, rs, "RMP-KRB-001")
	r.Target.Collection = "gpos"
	c, err := Compile(&r)
	if err != nil {
		t.Fatal(err)
	}
	if f := c.Evaluate(snap, er); f.Status != StatusNotEvaluated || !strings.Contains(f.Reason, "gpos") {
		t.Errorf("collection non prise en charge : %+v", f)
	}
}

func TestExprFunctions(t *testing.T) {
	rs, _ := Load(nil)
	r := *byID(t, rs, "RMP-PKI-001")
	r.Condition.Where = `hasFlag(obj.certificateNameFlag, 0x80000001) && !hasFlag(obj.enrollmentFlag, 0) && intersects(obj.publishedBy, ["X", "CORP-CA"])`
	c, err := Compile(&r)
	if err != nil {
		t.Fatal(err)
	}
	snap, er := testData()
	er.Templates[0].CertificateNameFlag = 0x80000001
	f := c.Evaluate(snap, er)
	if f.Status != StatusFail || len(f.Matches) != 1 || f.Matches[0].Object != "VPNUser" {
		t.Errorf("fonctions : %+v", f)
	}

	r.Condition.Where = `hasFlag(obj.publishedBy, 1)`
	c, err = Compile(&r)
	if err != nil {
		t.Fatal(err)
	}
	if f := c.Evaluate(snap, er); f.Status != StatusError || f.Reason == "" {
		t.Errorf("erreur d'exécution attendue : %+v", f)
	}
}
