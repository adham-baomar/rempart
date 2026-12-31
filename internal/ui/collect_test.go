// internal/ui/collect_test.go

package ui

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/collector"
)

type fakeCollector struct{ release chan struct{} }

func (fakeCollector) Auths() []string       { return []string{"kerberos"} }
func (fakeCollector) DefaultDomain() string { return "lab.test" }
func (fakeCollector) Doctor(context.Context, CollectRequest, string) (DoctorResult, error) {
	return DoctorResult{Checks: []DoctorCheck{{Name: "connexion au DC", Status: "ok"}}, Rules: 1}, nil
}

func (f fakeCollector) Collect(ctx context.Context, _ CollectRequest, _ string, progress func(collector.Step), warn func(string)) (string, string, error) {
	progress(collector.Step{N: 1, Total: 2, Label: "utilisateurs"})
	warn("avertissement")
	select {
	case <-f.release:
		return "nouveau.json", "résumé", nil
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

func waitState(t *testing.T, s *Server, ok func(jobState) bool) jobState {
	t.Helper()
	for i := 0; i < 500; i++ {
		if st := s.collect.state(); ok(st) {
			return st
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("état jamais atteint : %+v", s.collect.state())
	return jobState{}
}

func TestCollecte(t *testing.T) {
	s, c, base := start(t)
	login(t, s, c)
	fake := fakeCollector{release: make(chan struct{})}
	s.opts.Collector = fake
	post := map[string]string{"Origin": base, "Content-Type": "application/json"}
	for _, bad := range []string{
		`{"auth":"kerberos"}`,
		`{"domain":"lab.test","auth":"ntlm"}`,
		`{"domain":"lab test;x","auth":"kerberos"}`,
		`{"server":"dc/../x","auth":"kerberos"}`,
		`{"domain":"lab.test","auth":"kerberos","probes":["tout"]}`,
		`{"domain":"lab.test","auth":"kerberos","password":"x"}`,
	} {
		if code, body, _ := do(t, c, "POST", base+"/api/collect", bad, post); code != 400 {
			t.Errorf("%s : %d %s", bad, code, body)
		}
	}
	good := `{"domain":"lab.test","auth":"kerberos"}`
	if code, body, _ := do(t, c, "POST", base+"/api/doctor", good, post); code != 200 || !strings.Contains(body, "connexion au DC") {
		t.Errorf("diagnostic : %d %s", code, body)
	}
	if code, body, _ := do(t, c, "POST", base+"/api/collect", good, post); code != 202 {
		t.Fatalf("collecte : %d %s", code, body)
	}
	if code, _, _ := do(t, c, "POST", base+"/api/collect", good, post); code != 409 {
		t.Errorf("seconde collecte : %d", code)
	}
	close(fake.release)
	waitState(t, s, func(st jobState) bool { return !st.Running })
	_, body, _ := do(t, c, "GET", base+"/api/collect", "", nil)
	var st jobState
	if err := json.Unmarshal([]byte(body), &st); err != nil || st.File != "nouveau.json" || st.Error != "" || len(st.Warnings) != 1 {
		t.Errorf("fin : %v %s", err, body)
	}

	s.opts.Collector = fakeCollector{release: make(chan struct{})}
	if code, _, _ := do(t, c, "POST", base+"/api/collect", good, post); code != 202 {
		t.Fatal("relance refusée")
	}
	if code, _, _ := do(t, c, "POST", base+"/api/collect/cancel", "{}", post); code != 200 {
		t.Errorf("annulation : %d", code)
	}
	if got := waitState(t, s, func(st jobState) bool { return !st.Running }); got.File != "" || !strings.Contains(got.Error, "annulée") {
		t.Errorf("après annulation : %+v", got)
	}
}
