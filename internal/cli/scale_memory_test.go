// internal/cli/scale_memory_test.go
//
// Mesure manuelle de la mémoire et du temps par étape sur un très grand
// annuaire, avec des descripteurs de sécurité de taille réaliste :
//
//	RMP_PERF_OBJECTS=500000 go test -run TestScaleMemory -v -timeout 60m ./internal/cli
//
// Ignoré sans la variable (trop lourd pour la CI).
package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// typicalSD construit un descripteur d'environ 2 Ko : 36 ACE objet accordées à
// des groupes du domaine, comme l'héritage d'une UO.
func typicalSD(t *testing.T, dom winsec.SID) []byte {
	owner := dom.WithRID(512)
	acl := &winsec.ACL{Revision: 4}
	for i := range 36 {
		ace := winsec.ACE{Type: winsec.ACETypeAccessAllowedObject, Mask: 0x10, ObjectFlags: winsec.ACEObjectTypePresent,
			SID: dom.WithRID(uint32(5000 + i))}
		ace.ObjectType[0] = byte(i + 1)
		acl.ACEs = append(acl.ACEs, ace)
	}
	b, err := (&winsec.SecurityDescriptor{Revision: 1, Control: 0x8004, Owner: &owner, Group: &owner, DACL: acl}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// measure exécute step et journalise sa durée et le pic de tas pendant l'étape.
func measure(t *testing.T, name string, step func()) {
	runtime.GC()
	var peak uint64
	done, sampled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	start := time.Now()
	step()
	elapsed := time.Since(start)
	close(done)
	<-sampled
	t.Logf("%-10s %8v  pic du tas %6d Mo", name, elapsed.Round(100*time.Millisecond), peak>>20)
}

func TestScaleMemory(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("RMP_PERF_OBJECTS"))
	if err != nil || n <= 0 {
		t.Skip("mesure manuelle : définir RMP_PERF_OBJECTS")
	}
	path := filepath.Join(t.TempDir(), "snapshot.json")
	var snap, back *model.Snapshot
	measure(t, "collecte", func() {
		snap = bigSnapshot(n*72/100, n*24/100, n*4/100)
		sd := typicalSD(t, snap.Domain.SID)
		for i := range snap.Users {
			snap.Users[i].SecurityDescriptor = append([]byte(nil), sd...)
		}
		for i := range snap.Computers {
			snap.Computers[i].SecurityDescriptor = append([]byte(nil), sd...)
		}
		for i := range snap.Groups {
			snap.Groups[i].SecurityDescriptor = append([]byte(nil), sd...)
		}
	})
	measure(t, "écriture", func() {
		if err := writeSnapshotFile(path, snap, false, true); err != nil {
			t.Fatal(err)
		}
	})
	snap = nil
	measure(t, "lecture", func() {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		in, err := model.ReadInput(f)
		if err != nil {
			t.Fatal(err)
		}
		back = in.Snapshot
	})
	if st, err := os.Stat(path); err == nil {
		t.Logf("%d objets, snapshot %d Mo", n, st.Size()>>20)
	}
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.NewEngine(loaded)
	if err != nil {
		t.Fatal(err)
	}
	measure(t, "analyse", func() { svc.Analyze(back, engine, enrich.Options{}, nil, false, CurrentBuildInfo().Version) })
}
