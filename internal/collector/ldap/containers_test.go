// internal/collector/ldap/containers_test.go
//
// Collecte des conteneurs, GPO et AdminSDHolder sur un faux annuaire, puis
// sur un domaine où CN=Policies est illisible (absent) : collecte partielle.
package ldap

import (
	"context"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
)

func fakeContainers(t *testing.T, base string) *fakeServer {
	t.Helper()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		attrs := func(m map[string][]string) map[string][]string {
			if goldap.FindControl(req.controls, goldap.ControlTypeMicrosoftSDFlags) != nil {
				m["nTSecurityDescriptor"] = []string{"\x01\x00\x04\x8c"}
			}
			return m
		}
		switch {
		case req.base == base && req.filter == filterContainers:
			return []fakeEntry{
				{dn: base, attrs: attrs(map[string][]string{"name": {"corp"}, "objectClass": {"top", "domain", "domainDNS"},
					"gPLink": {"[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system," + base + ";0]"}})},
				{dn: "OU=Tier0," + base, attrs: attrs(map[string][]string{"name": {"Tier0"},
					"objectClass": {"top", "organizationalUnit"}, "gPOptions": {"1"}})},
			}, nil
		case strings.HasPrefix(req.base, "CN=Policies,CN=System,"):
			return []fakeEntry{{dn: "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + base,
				attrs: attrs(map[string][]string{"name": {"{31B2F340-016D-11D2-945F-00C04FB984F9}"},
					"displayName": {"Default Domain Policy"}, "flags": {"1"}, "versionNumber": {"7"},
					"gPCFileSysPath": {`\\corp.test\SysVol\corp.test\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}`}})}}, nil
		case strings.HasPrefix(req.base, "CN=AdminSDHolder,"):
			return []fakeEntry{{dn: req.base, attrs: attrs(map[string][]string{"name": {"AdminSDHolder"}})}}, nil
		}
		return nil, nil
	}
	return srv
}

func TestCollectContainers(t *testing.T) {
	rd := testRootDSE()
	srv := fakeContainers(t, rd.DefaultNamingContext)
	conn := dialFake(t, srv)
	cs, warnings, err := conn.CollectContainers(context.Background(), rd, CollectOptions{SecurityDescriptors: true})
	if err != nil || len(warnings) != 0 {
		t.Fatalf("%v %v", err, warnings)
	}
	if len(cs.Items) != 2 || cs.Items[0].GPLink == "" || !cs.Items[1].BlocksInheritance() || !cs.Items[1].HasClass("organizationalUnit") {
		t.Errorf("conteneurs : %+v", cs.Items)
	}
	if len(cs.GPOs) != 1 || cs.GPOs[0].DisplayName != "Default Domain Policy" || cs.GPOs[0].Flags != 1 ||
		cs.GPOs[0].Version != 7 || cs.GPOs[0].SecurityDescriptor == nil || !strings.HasPrefix(cs.GPOs[0].FileSysPath, `\\corp.test`) {
		t.Errorf("GPO : %+v", cs.GPOs)
	}
	if cs.AdminSDHolder == nil || cs.AdminSDHolder.SecurityDescriptor == nil {
		t.Errorf("AdminSDHolder : %+v", cs.AdminSDHolder)
	}
}

func TestCollectContainersPartial(t *testing.T) {
	rd := testRootDSE()
	srv := fakeContainers(t, rd.DefaultNamingContext)
	srv.noSuchObject = func(b string) bool {
		return strings.HasPrefix(b, "CN=Policies,") || strings.HasPrefix(b, "CN=AdminSDHolder,")
	}
	conn := dialFake(t, srv)
	cs, _, err := conn.CollectContainers(context.Background(), rd, CollectOptions{})
	if err != nil || len(cs.Items) != 2 || len(cs.GPOs) != 0 || cs.AdminSDHolder != nil {
		t.Fatalf("%+v %v", cs, err)
	}
}
