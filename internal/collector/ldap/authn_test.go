// internal/collector/ldap/authn_test.go

package ldap

import (
	"context"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

func TestCollectAuthN(t *testing.T) {
	rd := testRootDSE()
	container := AuthNContainer(rd)
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		if req.base != container {
			return nil, nil
		}
		switch req.filter {
		case filterAuthNPolicy:
			return []fakeEntry{
				{dn: "CN=Pol-T0," + container, attrs: map[string][]string{
					"name": {"Pol-T0"}, "msDS-AuthNPolicyEnforced": {"TRUE"},
					// 240 minutes en unités de 10^-7 s.
					"msDS-UserTGTLifetime":               {"144000000000"},
					"msDS-UserAllowedToAuthenticateFrom": {"\x01\x00\x04\x80"},
				}},
				{dn: "CN=Audit," + container, attrs: map[string][]string{"name": {"Audit"}, "msDS-AuthNPolicyEnforced": {"FALSE"}}},
			}, nil
		case filterAuthNSilo:
			return []fakeEntry{{dn: "CN=Silo-T0," + container, attrs: map[string][]string{
				"name": {"Silo-T0"}, "msDS-AuthNPolicySiloEnforced": {"TRUE"},
				"msDS-AuthNPolicySiloMembers": {"CN=adm-t0,OU=T0,DC=corp,DC=local", "CN=DC01,OU=Domain Controllers,DC=corp,DC=local"},
				"msDS-UserAuthNPolicy":        {"CN=Pol-T0," + container},
			}}}, nil
		}
		return nil, nil
	}
	conn := dialFake(t, srv)
	cfg, w, err := conn.CollectAuthN(context.Background(), rd, CollectOptions{SecurityDescriptors: true})
	if err != nil || len(w) != 0 {
		t.Fatal(err, w)
	}
	if len(cfg.Policies) != 2 || len(cfg.Silos) != 1 {
		t.Fatalf("%+v", cfg)
	}
	p := cfg.Policies[0]
	if !p.Enforced || p.UserTGTLifetime != 240*time.Minute || !p.UserAllowedFrom || p.UserAllowedTo {
		t.Errorf("stratégie : %+v", p)
	}
	if cfg.Policies[1].Enforced {
		t.Error("stratégie en audit lue comme appliquée")
	}
	s := cfg.Silos[0]
	if !s.Enforced || len(s.Members) != 2 || !strings.HasPrefix(s.UserPolicy, "CN=Pol-T0,") {
		t.Errorf("silo : %+v", s)
	}
}

// Schéma antérieur à 2012 R2 : conteneur absent, listes vides sans erreur.
func TestCollectAuthNNoContainer(t *testing.T) {
	rd := testRootDSE()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(fakeRequest) ([]fakeEntry, []goldap.Control) { return nil, nil }
	srv.noSuchObject = func(b string) bool { return strings.HasPrefix(b, "CN=AuthN Policy Configuration,") }
	conn := dialFake(t, srv)
	cfg, _, err := conn.CollectAuthN(context.Background(), rd, CollectOptions{})
	if err != nil || cfg == nil || cfg.Policies == nil || cfg.Silos == nil || len(cfg.Policies)+len(cfg.Silos) != 0 {
		t.Fatalf("%+v %v", cfg, err)
	}
}
