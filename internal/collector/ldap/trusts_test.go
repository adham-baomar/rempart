// internal/collector/ldap/trusts_test.go

package ldap

import (
	"context"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestCollectTrusts(t *testing.T) {
	rd := testRootDSE()
	base := rd.DefaultNamingContext
	partnerSID := winsec.MustParseSIDString("S-1-5-21-111-222-333")
	srv := newFakeServer(t, listenLocal(t))
	sdRequested := false
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		if goldap.FindControl(req.controls, goldap.ControlTypeMicrosoftSDFlags) != nil {
			sdRequested = true
		}
		if req.base != "CN=System,"+base || req.filter != filterTrusts {
			return nil, nil
		}
		return []fakeEntry{
			{dn: "CN=partner.test,CN=System," + base, attrs: map[string][]string{
				"name": {"partner.test"}, "trustPartner": {"partner.test"}, "flatName": {"PARTNER"},
				"securityIdentifier": {string(partnerSID.Bytes())}, "trustDirection": {"3"}, "trustType": {"2"},
				"trustAttributes": {"8"}, "msDS-SupportedEncryptionTypes": {"24"},
			}},
			{dn: "CN=EXAMPLE.ORG,CN=System," + base, attrs: map[string][]string{
				"name": {"EXAMPLE.ORG"}, "trustPartner": {"EXAMPLE.ORG"}, "trustDirection": {"2"}, "trustType": {"3"},
				"trustAttributes": {"1"},
			}},
		}, nil
	}
	conn := dialFake(t, srv)
	trusts, warnings, err := conn.CollectTrusts(context.Background(), rd, CollectOptions{SecurityDescriptors: true})
	if err != nil || len(warnings) != 0 {
		t.Fatalf("%v %v", err, warnings)
	}
	if sdRequested {
		t.Error("nTSecurityDescriptor demandé pour les approbations")
	}
	if len(trusts) != 2 {
		t.Fatalf("%d approbations", len(trusts))
	}
	f := trusts[0]
	if f.Partner != "partner.test" || f.FlatName != "PARTNER" || f.SID != partnerSID.String() ||
		!f.Inbound() || !f.Outbound() || f.Type != model.TrustTypeUplevel || !f.Has(model.TrustForestTransitive) ||
		!f.EncryptionTypesSet || f.EncryptionTypes != model.EncTypeAES128|model.EncTypeAES256 {
		t.Errorf("approbation de forêt : %+v", f)
	}
	m := trusts[1]
	if m.SID != "" || m.Inbound() || !m.Outbound() || m.Type != model.TrustTypeMIT || m.EncryptionTypesSet {
		t.Errorf("royaume MIT : %+v", m)
	}
}

func TestCollectTrustsNone(t *testing.T) {
	rd := testRootDSE()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(fakeRequest) ([]fakeEntry, []goldap.Control) { return nil, nil }
	conn := dialFake(t, srv)
	trusts, _, err := conn.CollectTrusts(context.Background(), rd, CollectOptions{})
	if err != nil || trusts == nil || len(trusts) != 0 {
		t.Fatalf("%v %v", trusts, err)
	}
	// CN=System absent : liste vide, pas d'erreur.
	srv.noSuchObject = func(b string) bool { return strings.HasPrefix(b, "CN=System,") }
	if trusts, _, err := conn.CollectTrusts(context.Background(), rd, CollectOptions{}); err != nil || len(trusts) != 0 {
		t.Fatalf("%v %v", trusts, err)
	}
}
