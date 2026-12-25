package entra

import (
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

var dom = winsec.MustParseSIDString("S-1-5-21-1-2-3")

// snapshot : helpdesk a le contrôle total sur cloudadm ; t0adm est membre des
// administrateurs du domaine ; parti est désactivé.
func snapshot(t *testing.T) *model.Snapshot {
	t.Helper()
	d := winsec.SecurityDescriptor{DACL: &winsec.ACL{ACEs: []winsec.ACE{
		{Type: winsec.ACETypeAccessAllowed, Mask: 0x000f01ff, SID: dom.WithRID(1002)}}}}
	sd, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	principal := func(name string, rid uint32) model.Principal {
		return model.Principal{Object: model.Object{DN: "CN=" + name + ",DC=corp,DC=test", Name: name}, SID: dom.WithRID(rid), SAMAccountName: name}
	}
	user := func(name string, rid uint32, enabled bool) model.User {
		return model.User{Principal: principal(name, rid), Account: model.Account{Enabled: enabled, PrimaryGroupID: 513}}
	}
	cloudadm := user("cloudadm", 1001, true)
	cloudadm.SecurityDescriptor = sd
	return &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta:          model.Meta{StartedAt: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)},
		Domain:        model.Domain{Object: model.Object{DN: "DC=corp,DC=test"}, DNSName: "corp.test", SID: dom},
		Users:         []model.User{cloudadm, user("helpdesk", 1002, true), user("t0adm", 1003, true), user("parti", 1004, false)},
		Groups:        []model.Group{{Principal: principal("Domain Admins", 512), Members: []string{"CN=t0adm,DC=corp,DC=test"}}},
	}
}

const export = "\ufeff" + `{"schema":"rempart-entra/1","tenantId":"t","exportedAt":"2026-12-25T10:00:00Z",
"users":[
{"id":"a","userPrincipalName":"cloudadm@corp.test","accountEnabled":true,"onPremisesSyncEnabled":true,"onPremisesSecurityIdentifier":"S-1-5-21-1-2-3-1001"},
{"id":"b","userPrincipalName":"t0adm@corp.test","accountEnabled":true,"onPremisesSyncEnabled":true,"onPremisesSecurityIdentifier":"S-1-5-21-1-2-3-1003"},
{"id":"c","userPrincipalName":"parti@corp.test","accountEnabled":true,"onPremisesSyncEnabled":true,"onPremisesSecurityIdentifier":"S-1-5-21-1-2-3-1004"},
{"id":"d","userPrincipalName":"ailleurs@corp.test","accountEnabled":true,"onPremisesSyncEnabled":true,"onPremisesSecurityIdentifier":"S-1-5-21-9-9-9-1100"},
{"id":"e","userPrincipalName":"nuage@corp.test","accountEnabled":true,"onPremisesSyncEnabled":null,"onPremisesSecurityIdentifier":null}],
"roles":[
{"roleTemplateId":"62e90394-69f5-4237-9190-012177145e10","roleName":"Global Administrator","principalId":"a","eligible":false},
{"roleTemplateId":"fe930be7-5e62-47db-91af-98c3a49a38b1","roleName":"User Administrator","principalId":"b","eligible":true},
{"roleTemplateId":"62e90394-69f5-4237-9190-012177145e10","roleName":"Global Administrator","principalId":"e","eligible":false}],
"mfa":[{"id":"a","isMfaRegistered":true},{"id":"e","isMfaRegistered":false}],
"warnings":[]}`

func TestAnalyze(t *testing.T) {
	e, err := Parse([]byte(export))
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshot(t)
	r := Analyze(e, snap, enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{}))
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.ID] = strings.Join(f.Objects, "|")
	}
	want := map[string]string{
		"RMP-ENTRA-001": "cloudadm@corp.test (AD : cloudadm) : Global Administrator",
		"RMP-ENTRA-002": "cloudadm@corp.test (Global Administrator) : 1 compte(s) AD peuvent en prendre le contrôle, par exemple helpdesk → cloudadm",
		"RMP-ENTRA-003": "t0adm@corp.test (AD : t0adm)",
		"RMP-ENTRA-004": "t0adm@corp.test (AD : t0adm) : User Administrator (éligible)",
		"RMP-ENTRA-005": "nuage@corp.test : Global Administrator",
		"RMP-ENTRA-006": "parti@corp.test (AD : parti désactivé)",
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s : %q, attendu %q", id, got[id], w)
		}
	}
	if r.Synced != 4 || r.Matched != 3 || len(r.Unmatched) != 1 || r.RoleHolders != 3 {
		t.Errorf("compteurs : %+v", r)
	}
	e.MFA = nil
	if r = Analyze(e, snap, enrich.BuildWith(snap, snap.Meta.StartedAt, enrich.Options{})); len(r.Unchecked) != 1 {
		t.Errorf("MFA non lue : %v", r.Unchecked)
	}
}

func TestParseRefuses(t *testing.T) {
	for _, bad := range []string{``, `{}`, `{"schema":"autre","users":[{}]}`, `{"schema":"rempart-entra/1","users":[]}`} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepté : %q", bad)
		}
	}
}
