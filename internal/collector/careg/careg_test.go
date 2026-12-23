// internal/collector/careg/careg_test.go
//
// Lecture du registre des autorités avec un lecteur simulé : autorité lue,
// autorité injoignable, autorité sans nom DNS, échec total et absence de lecteur.
package careg

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

type fakeReader map[string]*model.CARegistry

func (f fakeReader) Read(host, ca string) (*model.CARegistry, error) {
	if r, ok := f[host+"|"+ca]; ok {
		c := *r
		return &c, nil
	}
	return nil, errors.New("Accès refusé")
}

func TestCollect(t *testing.T) {
	r := fakeReader{"ca1.corp|CORP-CA": {EditFlags: model.EditfAttributeSubjectAltName2, ActivePolicy: DefaultPolicy}}
	es := []model.EnrollmentService{
		{CAName: "CORP-CA", DNSHostName: "ca1.corp"},
		{CAName: "OLD-CA", DNSHostName: "ca2.corp"},
		{CAName: "NOHOST"},
	}
	ok, w, err := Collect(context.Background(), r, es)
	if !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if es[0].Registry == nil || es[0].Registry.Host != "ca1.corp" || es[0].Registry.EditFlags != model.EditfAttributeSubjectAltName2 {
		t.Errorf("CORP-CA : %+v", es[0].Registry)
	}
	if es[1].Registry == nil || !strings.Contains(es[1].Registry.Error, "Accès refusé") || es[2].Registry != nil {
		t.Errorf("OLD-CA / NOHOST : %+v / %+v", es[1].Registry, es[2].Registry)
	}
	if len(w) != 1 || !strings.Contains(w[0], "OLD-CA") {
		t.Errorf("avertissements : %v", w)
	}
}

func TestCollectFailures(t *testing.T) {
	es := []model.EnrollmentService{{CAName: "CORP-CA", DNSHostName: "ca1.corp"}}
	if ok, _, err := Collect(context.Background(), fakeReader{}, es); ok || err == nil {
		t.Errorf("aucune autorité lisible : %v %v", ok, err)
	}
	if _, _, err := Collect(context.Background(), nil, es); !errors.Is(err, ErrUnsupported) {
		t.Errorf("sans lecteur : %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Collect(ctx, fakeReader{}, es); !errors.Is(err, context.Canceled) {
		t.Errorf("annulation : %v", err)
	}
}
