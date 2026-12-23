// internal/collector/forest_test.go
package collector

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/collector/collectortest"
	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
	"github.com/adham-baomar/rempart/internal/model"
)

// testForest : corp.test (racine), emea.corp.test (2 DC + 1 RODC),
// apac.corp.test (1 DC), staging.corp.test (désactivé).
func testForest() *model.Forest {
	return &model.Forest{
		RootDomain: "corp.test", FunctionalLevel: 7,
		Domains: []model.ForestDomain{
			{DNSName: "corp.test", DN: "DC=corp,DC=test", Root: true, TreeRoot: true,
				DCs: []model.ForestDC{{Host: "dc01.corp.test", GC: true}}},
			{DNSName: "emea.corp.test", DN: "DC=emea,DC=corp,DC=test", Parent: "corp.test",
				DCs: []model.ForestDC{{Host: "emeadc1.emea.corp.test"}, {Host: "emeadc2.emea.corp.test"}, {Host: "emearodc.emea.corp.test", RODC: true}}},
			{DNSName: "apac.corp.test", DN: "DC=apac,DC=corp,DC=test", Parent: "corp.test",
				DCs: []model.ForestDC{{Host: "apacdc1.apac.corp.test"}}},
			{DNSName: "staging.corp.test", DN: "DC=staging,DC=corp,DC=test", Parent: "corp.test", Disabled: true},
		},
	}
}

// childSession renvoie une session sur le domaine de partition dn.
func childSession(host, dn, sid string) *collectortest.Session {
	s := collectortest.New()
	s.Host = host
	rd := *s.RootDSE
	rd.DefaultNamingContext = dn
	rd.DNSHostName = host
	s.RootDSE = &rd
	s.SID = sid
	return s
}

// forestDialer simule le réseau : sessions par DC explicite, ou par domaine
// pour la découverte DNS (Server vide). Toute autre cible est injoignable.
type forestDialer struct {
	mu       sync.Mutex
	byServer map[string]*collectortest.Session
	byDomain map[string]*collectortest.Session
	tried    []string
}

func (f *forestDialer) dial(_ context.Context, o ldapc.Options) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := o.Server
	if key == "" {
		key = "dns:" + o.Domain
		f.tried = append(f.tried, key)
		if s := f.byDomain[o.Domain]; s != nil {
			return s, nil
		}
		return nil, errors.New("aucun enregistrement SRV")
	}
	f.tried = append(f.tried, key)
	if s := f.byServer[key]; s != nil {
		return s, nil
	}
	return nil, errors.New("connexion refusée")
}

func forestOptions(d *forestDialer, mutate func(*ForestOptions)) ForestOptions {
	clock := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	o := ForestOptions{Options: Options{
		LDAP:        ldapc.Options{Domain: "corp.test", TLS: ldapc.TLSOptions{ServerName: "dc01.corp.test"}},
		Credentials: ldapc.Credentials{Method: ldapc.AuthKerberos, SPN: "ldap/dc01.corp.test"},
		Collect:     ldapc.CollectOptions{SecurityDescriptors: true},
		CARegistry:  CARegistryOptions{Enabled: true, Reader: caRegReader{}},
		ToolVersion: "v1.7.0-test",
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dialer:      d.dial,
		now: func() time.Time {
			clock = clock.Add(time.Second)
			return clock
		},
	}}
	if mutate != nil {
		mutate(&o)
	}
	return o
}

func TestRunForest(t *testing.T) {
	root := collectortest.New()
	root.Forest = testForest()
	emea := childSession("emeadc2.emea.corp.test", "DC=emea,DC=corp,DC=test", "S-1-5-21-1-2-3")
	emea.Forest = testForest()
	apac := childSession("apacdc9.apac.corp.test", "DC=apac,DC=corp,DC=test", "S-1-5-21-4-5-6")
	d := &forestDialer{
		byDomain: map[string]*collectortest.Session{"corp.test": root},
		byServer: map[string]*collectortest.Session{"emeadc2.emea.corp.test": emea, "apacdc9.apac.corp.test": apac},
	}
	b, err := RunForest(context.Background(), forestOptions(d, func(o *ForestOptions) {
		o.DomainServers = map[string]string{"apac.corp.test": "apacdc9.apac.corp.test"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if b.Kind != model.KindForest || b.Meta.ToolVersion != "v1.7.0-test" || b.Forest.RootDomain != "corp.test" || len(b.Meta.Errors) != 0 {
		t.Errorf("fichier : %+v", b.Meta)
	}
	if got := strings.Join(b.DomainNames(), ","); got != "corp.test,emea.corp.test,apac.corp.test" {
		t.Fatalf("domaines : %s", got)
	}
	if len(b.Meta.Warnings) != 1 || !strings.Contains(b.Meta.Warnings[0], "staging.corp.test") {
		t.Errorf("avertissements : %v", b.Meta.Warnings)
	}
	// emea : DNS puis emeadc1 injoignables, emeadc2 répond ; le RODC n'est pas essayé.
	if got := strings.Join(d.tried, ","); got != "dns:corp.test,dns:emea.corp.test,emeadc1.emea.corp.test,emeadc2.emea.corp.test,apacdc9.apac.corp.test" {
		t.Errorf("cibles essayées : %s", got)
	}
	// Le SPN du DC de départ n'est pas réutilisé ailleurs.
	if emea.LastCred.SPN != "" || root.LastCred.SPN != "ldap/dc01.corp.test" {
		t.Errorf("SPN : racine %q, enfant %q", root.LastCred.SPN, emea.LastCred.SPN)
	}
	e := b.Snapshot("emea.corp.test")
	if e.Domain.SID.String() != "S-1-5-21-1-2-3" || e.Meta.Connection.DC != "emeadc2.emea.corp.test" {
		t.Errorf("snapshot emea : %s %s", e.Domain.SID, e.Meta.Connection.DC)
	}
	// Registre des autorités : lu une fois, recopié dans les autres domaines.
	if !e.Meta.HasSource(model.SourceRPCRegistry) || e.ADCS.EnrollmentServices[0].Registry == nil ||
		e.ADCS.EnrollmentServices[0].Registry.EditFlags != model.EditfAttributeSubjectAltName2 {
		t.Errorf("registre des autorités non partagé : %v", e.Meta.Sources)
	}
	if !b.Domains[0].Meta.HasSource(model.SourceLDAPForest) || len(b.Domains[0].Forest.Domains) != 4 {
		t.Errorf("forêt absente du snapshot racine : %v", b.Domains[0].Meta.Sources)
	}
}

func TestRunForestPartial(t *testing.T) {
	root := collectortest.New()
	root.Forest = testForest()
	// emea refuse l'authentification : un seul essai, pas de DC suivant.
	emea := childSession("emeadc1.emea.corp.test", "DC=emea,DC=corp,DC=test", "S-1-5-21-1-2-3")
	emea.BindErr = errors.New("identifiants refusés")
	d := &forestDialer{
		byDomain: map[string]*collectortest.Session{"corp.test": root},
		byServer: map[string]*collectortest.Session{"emeadc1.emea.corp.test": emea},
	}
	b, err := RunForest(context.Background(), forestOptions(d, nil))
	if err == nil || !strings.Contains(err.Error(), "2 domaine(s)") {
		t.Fatalf("erreur attendue : %v", err)
	}
	if got := strings.Join(b.DomainNames(), ","); got != "corp.test" {
		t.Errorf("domaines collectés : %s", got)
	}
	if len(b.Meta.Errors) != 2 || b.Meta.Errors[0].Domain != "emea.corp.test" || !strings.Contains(b.Meta.Errors[0].Message, "identifiants refusés") ||
		b.Meta.Errors[1].Domain != "apac.corp.test" || !strings.Contains(b.Meta.Errors[1].Message, "aucun DC joignable (2 essai(s))") {
		t.Errorf("erreurs : %+v", b.Meta.Errors)
	}
	for _, tried := range d.tried {
		if tried == "emeadc2.emea.corp.test" {
			t.Error("DC suivant essayé après un refus d'authentification")
		}
	}
}

func TestRunForestSingleDomain(t *testing.T) {
	root := collectortest.New()
	d := &forestDialer{byDomain: map[string]*collectortest.Session{"corp.test": root}}
	b, err := RunForest(context.Background(), forestOptions(d, nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Domains) != 1 || b.Domains[0] == nil || len(d.tried) != 1 || b.Meta.Duration != 3*time.Second {
		t.Errorf("forêt d'un domaine : %v %v %s", b.DomainNames(), d.tried, b.Meta.Duration)
	}
}

func TestRunForestWithoutConfiguration(t *testing.T) {
	root := collectortest.New()
	root.ForestErr = errors.New("accès refusé")
	d := &forestDialer{byDomain: map[string]*collectortest.Session{"corp.test": root}}
	_, err := RunForest(context.Background(), forestOptions(d, nil))
	if err == nil || !strings.Contains(err.Error(), "sans --forest") {
		t.Fatalf("erreur attendue : %v", err)
	}
}

func TestRunForestFailureNotBlocking(t *testing.T) {
	sess := collectortest.New()
	sess.ForestErr = errors.New("accès refusé")
	snap, err := runWith(t, sess, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Forest != nil || snap.Meta.HasSource(model.SourceLDAPForest) || len(snap.Meta.Errors) != 1 || snap.Meta.Errors[0].Collection != "forest" {
		t.Errorf("échec de la forêt : %v %v", snap.Meta.Sources, snap.Meta.Errors)
	}
}
