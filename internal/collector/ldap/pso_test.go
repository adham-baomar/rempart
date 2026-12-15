// internal/collector/ldap/pso_test.go

package ldap

import (
	"context"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

func TestCollectPSO(t *testing.T) {
	rd := testRootDSE()
	base := rd.DefaultNamingContext
	container := "CN=Password Settings Container,CN=System," + base
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		if req.base != container || req.filter != filterPSO {
			return nil, nil
		}
		return []fakeEntry{
			{dn: "CN=Admins," + container, attrs: map[string][]string{
				"name": {"Admins"}, "msDS-PasswordSettingsPrecedence": {"10"}, "msDS-MinimumPasswordLength": {"16"},
				"msDS-PasswordHistoryLength": {"24"}, "msDS-PasswordComplexityEnabled": {"TRUE"},
				"msDS-PasswordReversibleEncryptionEnabled": {"FALSE"},
				// -42 jours et -1 jour en intervalles de 100 ns.
				"msDS-MaximumPasswordAge": {"-36288000000000"}, "msDS-MinimumPasswordAge": {"-864000000000"},
				"msDS-LockoutThreshold": {"5"}, "msDS-LockoutDuration": {"-18000000000"},
				"msDS-LockoutObservationWindow": {"-18000000000"},
				"msDS-PSOAppliesTo":             {"CN=Domain Admins,CN=Users," + base, "CN=adm,CN=Users," + base},
			}},
			// Objet renvoyé sans ses paramètres : compte sans droit de lecture.
			{dn: "CN=Services," + container, attrs: map[string][]string{"name": {"Services"}}},
		}, nil
	}
	conn := dialFake(t, srv)
	psos, warnings, err := conn.CollectPSO(context.Background(), rd, CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(psos) != 2 {
		t.Fatalf("%d PSO", len(psos))
	}
	a := psos[0]
	if !a.Readable || a.Precedence != 10 || a.MinLength != 16 || a.HistoryLength != 24 || !a.Complexity || a.Reversible ||
		a.MaxAge != 42*24*time.Hour || a.MinAge != 24*time.Hour || a.LockoutThreshold != 5 ||
		a.LockoutDuration != 30*time.Minute || a.LockoutObservation != 30*time.Minute || len(a.AppliesTo) != 2 {
		t.Errorf("PSO lisible : %+v", a)
	}
	if psos[1].Readable {
		t.Error("PSO sans paramètres marquée lisible")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "Services") {
		t.Errorf("avertissements : %v", warnings)
	}
}

func TestCollectPSONone(t *testing.T) {
	rd := testRootDSE()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(fakeRequest) ([]fakeEntry, []goldap.Control) { return nil, nil }
	conn := dialFake(t, srv)
	psos, _, err := conn.CollectPSO(context.Background(), rd, CollectOptions{})
	if err != nil || psos == nil || len(psos) != 0 {
		t.Fatalf("%v %v", psos, err)
	}
	// Conteneur absent (niveau fonctionnel < 2008) : liste vide, pas d'erreur.
	srv.noSuchObject = func(b string) bool { return strings.HasPrefix(b, "CN=Password Settings Container,") }
	if psos, _, err := conn.CollectPSO(context.Background(), rd, CollectOptions{}); err != nil || len(psos) != 0 {
		t.Fatalf("%v %v", psos, err)
	}
}
