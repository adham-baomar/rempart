// internal/collector/progress_test.go
package collector_test

import (
	"context"
	"testing"

	"github.com/adham-baomar/rempart/internal/collector"
	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
)

// Chaque option activée ajoute exactement une étape, et la dernière porte le
// numéro total.
func TestProgressStepsReachTotal(t *testing.T) {
	var steps []collector.Step
	_, err := collector.Run(context.Background(), collector.Options{
		LDAP:     ldapc.Options{Server: "dc01.corp.test"},
		SACL:     collector.SACLOptions{Enabled: true},
		Progress: func(s collector.Step) { steps = append(steps, s) },
		Dialer: func(context.Context, ldapc.Options) (collector.Session, error) {
			return collectortest.New(), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range steps {
		if s.N != i+1 || s.Total != 15 || s.Label == "" {
			t.Fatalf("étape %d : %+v", i, s)
		}
	}
	if len(steps) != 15 {
		t.Fatalf("%d étapes", len(steps))
	}
}
