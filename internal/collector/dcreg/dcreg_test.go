// internal/collector/dcreg/dcreg_test.go
package dcreg

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

type fakeReader map[string]*model.DCRegistry

func (f fakeReader) Read(host string) (*model.DCRegistry, error) {
	if r, ok := f[host]; ok {
		return r, nil
	}
	return nil, errors.New("accès refusé")
}

func dc(name, host string, enabled bool) model.Computer {
	return model.Computer{
		Principal:   model.Principal{SAMAccountName: name},
		Account:     model.Account{Enabled: enabled, UserAccountControl: model.UACServerTrustAccount},
		DNSHostName: host,
	}
}

func TestCollect(t *testing.T) {
	two := uint32(2)
	r := fakeReader{"dc01.corp.test": {LDAPServerIntegrity: &two, SpoolerStart: &two, SpoolerError: "refusé"}}
	pcs := []model.Computer{
		dc("DC01$", "dc01.corp.test", true),
		dc("DC02$", "dc02.corp.test", true), // illisible
		dc("DC03$", "", true),               // sans nom DNS
		dc("DC04$", "dc04.corp.test", false),
		{Principal: model.Principal{SAMAccountName: "PC$"}, DNSHostName: "pc.corp.test", Account: model.Account{Enabled: true}},
	}
	out, ok, warns, err := Collect(context.Background(), r, pcs)
	if err != nil || !ok || len(out) != 2 {
		t.Fatalf("ok=%v err=%v out=%+v", ok, err, out)
	}
	if out[0].Account != "DC01$" || out[0].Host != "dc01.corp.test" || *out[0].LDAPServerIntegrity != 2 || out[1].Error == "" {
		t.Errorf("relevés : %+v", out)
	}
	if len(warns) != 3 || !strings.Contains(strings.Join(warns, "|"), "Spouleur") {
		t.Errorf("avertissements : %q", warns)
	}
	if _, ok, _, err := Collect(context.Background(), fakeReader{}, pcs[1:2]); ok || err == nil {
		t.Error("aucun DC lisible : erreur attendue")
	}
	if _, _, _, err := Collect(context.Background(), nil, pcs); !errors.Is(err, ErrUnsupported) {
		t.Errorf("sans lecteur : %v", err)
	}
}
