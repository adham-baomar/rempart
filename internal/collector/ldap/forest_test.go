// internal/collector/ldap/forest_test.go

package ldap

import (
	"context"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
)

// forestEntries décrit une forêt corp.test avec un enfant (emea.corp.test), une
// seconde arborescence (partner.example) et les partitions non-domaine.
func forestEntries() (refs, sites []fakeEntry) {
	part := "CN=Partitions," + testConfigDN
	refs = []fakeEntry{
		{dn: "CN=CORP," + part, attrs: map[string][]string{
			"nCName": {testDomainDN}, "dnsRoot": {"corp.test"}, "nETBIOSName": {"CORP"}, "systemFlags": {"3"},
		}},
		{dn: "CN=EMEA," + part, attrs: map[string][]string{
			"nCName": {"DC=emea,DC=corp,DC=test"}, "dnsRoot": {"EMEA.corp.test."}, "nETBIOSName": {"EMEA"},
			"systemFlags": {"3"}, "trustParent": {"CN=CORP," + part},
		}},
		{dn: "CN=PARTNER," + part, attrs: map[string][]string{
			"nCName": {"DC=partner,DC=example"}, "dnsRoot": {"partner.example"}, "nETBIOSName": {"PARTNER"},
			"systemFlags": {"3"}, "rootTrust": {"CN=CORP," + part},
		}},
		{dn: "CN=STAGING," + part, attrs: map[string][]string{
			"nCName": {"DC=staging,DC=corp,DC=test"}, "dnsRoot": {"staging.corp.test"}, "systemFlags": {"3"},
			"Enabled": {"FALSE"}, "trustParent": {"CN=CORP," + part},
		}},
		{dn: "CN=Enterprise Configuration," + part, attrs: map[string][]string{
			"nCName": {testConfigDN}, "dnsRoot": {"corp.test"}, "systemFlags": {"1"},
		}},
		{dn: "CN=Enterprise Schema," + part, attrs: map[string][]string{
			"nCName": {"CN=Schema," + testConfigDN}, "dnsRoot": {"corp.test"}, "systemFlags": {"1"},
		}},
		{dn: "CN=ForestDnsZones," + part, attrs: map[string][]string{
			"nCName": {"DC=ForestDnsZones," + testDomainDN}, "dnsRoot": {"ForestDnsZones.corp.test"}, "systemFlags": {"5"},
		}},
	}
	srv := func(site, name string) string {
		return "CN=" + name + ",CN=Servers,CN=" + site + ",CN=Sites," + testConfigDN
	}
	sites = []fakeEntry{
		{dn: srv("Paris", "DC01"), attrs: map[string][]string{"objectClass": {"top", "server"}, "dNSHostName": {"DC01.corp.test"}}},
		{dn: "CN=NTDS Settings," + srv("Paris", "DC01"), attrs: map[string][]string{
			"objectClass": {"top", "applicationSettings", "nTDSDSA"}, "msDS-HasDomainNCs": {testDomainDN}, "options": {"1"},
		}},
		{dn: srv("Londres", "EMEADC1"), attrs: map[string][]string{"objectClass": {"top", "server"}, "dNSHostName": {"emeadc1.emea.corp.test"}}},
		{dn: "CN=NTDS Settings," + srv("Londres", "EMEADC1"), attrs: map[string][]string{
			"objectClass": {"top", "applicationSettings", "nTDSDSA"}, "hasMasterNCs": {testConfigDN, "DC=emea,DC=corp,DC=test"}, "options": {"0"},
		}},
		{dn: srv("Londres", "EMEARODC"), attrs: map[string][]string{"objectClass": {"top", "server"}, "dNSHostName": {"emearodc.emea.corp.test"}}},
		{dn: "CN=NTDS Settings," + srv("Londres", "EMEARODC"), attrs: map[string][]string{
			"objectClass": {"top", "applicationSettings", "nTDSDSA", "nTDSDSARO"}, "msDS-HasDomainNCs": {"DC=emea,DC=corp,DC=test"},
		}},
		// Métadonnées orphelines : serveur sans NTDS Settings utile.
		{dn: "CN=NTDS Settings," + srv("Paris", "OLD"), attrs: map[string][]string{
			"objectClass": {"nTDSDSA"}, "msDS-HasDomainNCs": {testDomainDN},
		}},
	}
	return refs, sites
}

func TestCollectForest(t *testing.T) {
	rd := testRootDSE()
	refs, sites := forestEntries()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		switch req.base {
		case "CN=Partitions," + testConfigDN:
			return refs, nil
		case "CN=Sites," + testConfigDN:
			return sites, nil
		case "CN=Directory Service,CN=Windows NT,CN=Services," + testConfigDN:
			return []fakeEntry{{dn: req.base, attrs: map[string][]string{"dSHeuristics": {"0000002"}}}}, nil
		case "CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services," + testConfigDN:
			return []fakeEntry{{dn: "CN=clef," + req.base, attrs: map[string][]string{
				"name": {"clef"}, "nTSecurityDescriptor": {"sd"}, "objectClass": {"top", "msKds-ProvRootKey"},
			}}}, nil
		}
		return nil, nil
	}
	conn := dialFake(t, srv)
	f, warnings, err := conn.CollectForest(context.Background(), rd, CollectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "1 objet(s) NTDS Settings") {
		t.Errorf("avertissements : %v", warnings)
	}
	if f.DSHeuristics == nil || *f.DSHeuristics != "0000002" {
		t.Errorf("dSHeuristics : %v", f.DSHeuristics)
	}
	if len(f.KDSRootKeys) != 1 || f.KDSRootKeys[0].Name != "clef" || string(f.KDSRootKeys[0].SecurityDescriptor) != "sd" {
		t.Errorf("clés KDS : %+v", f.KDSRootKeys)
	}
	if f.RootDomain != "corp.test" || f.FunctionalLevel != 7 {
		t.Errorf("forêt : %+v", f)
	}
	var names []string
	for _, d := range f.Domains {
		names = append(names, d.DNSName)
	}
	if got := strings.Join(names, ","); got != "corp.test,emea.corp.test,partner.example,staging.corp.test" {
		t.Fatalf("domaines : %s", got)
	}
	root := f.Domains[0]
	if !root.Root || !root.TreeRoot || root.Parent != "" || root.NetBIOSName != "CORP" ||
		len(root.DCs) != 1 || root.DCs[0].Host != "dc01.corp.test" || !root.DCs[0].GC || root.DCs[0].Site != "Paris" {
		t.Errorf("racine : %+v", root)
	}
	emea := f.Domain("EMEA.CORP.TEST")
	if emea == nil || emea.Root || emea.TreeRoot || emea.Parent != "corp.test" || len(emea.DCs) != 2 {
		t.Fatalf("enfant : %+v", emea)
	}
	if emea.DCs[0].Host != "emeadc1.emea.corp.test" || emea.DCs[0].RODC || emea.DCs[0].GC ||
		emea.DCs[1].Host != "emearodc.emea.corp.test" || !emea.DCs[1].RODC {
		t.Errorf("DC de l'enfant : %+v", emea.DCs)
	}
	if w := emea.WritableDCs(); len(w) != 1 || w[0] != "emeadc1.emea.corp.test" {
		t.Errorf("DC inscriptibles : %v", w)
	}
	partner := f.Domain("partner.example")
	if partner.Root || !partner.TreeRoot || partner.Parent != "" {
		t.Errorf("seconde arborescence : %+v", partner)
	}
	if staging := f.Domain("staging.corp.test"); !staging.Disabled || staging.Parent != "corp.test" {
		t.Errorf("crossRef désactivé : %+v", staging)
	}
}

func TestCollectForestSitesUnreadable(t *testing.T) {
	rd := testRootDSE()
	refs, _ := forestEntries()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		if req.base == "CN=Partitions,"+testConfigDN {
			return refs[:1], nil
		}
		return nil, nil
	}
	conn := dialFake(t, srv)
	f, _, err := conn.CollectForest(context.Background(), rd, CollectOptions{})
	if err != nil || len(f.Domains) != 1 || len(f.Domains[0].DCs) != 0 {
		t.Fatalf("%v %+v", err, f)
	}
}

func TestCollectForestNoDomain(t *testing.T) {
	rd := testRootDSE()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(fakeRequest) ([]fakeEntry, []goldap.Control) { return nil, nil }
	conn := dialFake(t, srv)
	if _, _, err := conn.CollectForest(context.Background(), rd, CollectOptions{}); err == nil {
		t.Fatal("forêt sans domaine acceptée")
	}
}

func TestParentAndSite(t *testing.T) {
	p, s := parentAndSite("CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris-Est,CN=Sites,CN=Configuration,DC=x")
	if !strings.EqualFold(p, "CN=DC1,CN=Servers,CN=Paris-Est,CN=Sites,CN=Configuration,DC=x") || s != "Paris-Est" {
		t.Errorf("%q %q", p, s)
	}
	if p, s := parentAndSite("bad"); p != "" || s != "" {
		t.Errorf("%q %q", p, s)
	}
}
