// internal/collector/ldap/rootdse_test.go
package ldap

import (
	"context"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

func rootDSEEntry(now time.Time, extraCaps ...string) map[string][]string {
	return map[string][]string{
		"defaultNamingContext":          {"DC=corp,DC=example,DC=com"},
		"configurationNamingContext":    {"CN=Configuration,DC=example,DC=com"},
		"schemaNamingContext":           {"CN=Schema,CN=Configuration,DC=example,DC=com"},
		"rootDomainNamingContext":       {"DC=example,DC=com"},
		"namingContexts":                {"DC=corp,DC=example,DC=com", "CN=Configuration,DC=example,DC=com", "CN=Schema,CN=Configuration,DC=example,DC=com", "DC=DomainDnsZones,DC=corp,DC=example,DC=com", "DC=ForestDnsZones,DC=example,DC=com"},
		"dnsHostName":                   {"DC01.corp.example.com"},
		"serverName":                    {"CN=DC01,CN=Servers,CN=Paris,CN=Sites,CN=Configuration,DC=example,DC=com"},
		"dsServiceName":                 {"CN=NTDS Settings,CN=DC01,CN=Servers,CN=Paris,CN=Sites,CN=Configuration,DC=example,DC=com"},
		"ldapServiceName":               {"example.com:dc01$@CORP.EXAMPLE.COM"},
		"domainFunctionality":           {"7"},
		"forestFunctionality":           {"7"},
		"domainControllerFunctionality": {"10"},
		"supportedControl":              {goldap.ControlTypePaging, goldap.ControlTypeMicrosoftSDFlags, "1.2.840.113556.1.4.417"},
		"supportedCapabilities":         append([]string{capActiveDirectory, capLDAPInteg, "1.2.840.113556.1.4.1935"}, extraCaps...),
		"supportedSASLMechanisms":       {"GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"},
		"isGlobalCatalogReady":          {"TRUE"},
		"isSynchronized":                {"TRUE"},
		"highestCommittedUSN":           {"1234567"},
		"currentTime":                   {now.UTC().Format("20060102150405.0Z")},
	}
}

func TestReadRootDSE(t *testing.T) {
	srv := newFakeServer(t, listenLocal(t))
	srv.searchFn = func(base string, _ []goldap.Control) ([]fakeEntry, []goldap.Control) {
		if base != "" {
			return nil, nil
		}
		return []fakeEntry{{dn: "", attrs: rootDSEEntry(time.Now())}}, nil
	}
	conn := dialFake(t, srv)

	r, err := conn.ReadRootDSE(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.DomainDNSName() != "corp.example.com" || r.ForestDNSName() != "example.com" {
		t.Errorf("noms DNS : %q / %q", r.DomainDNSName(), r.ForestDNSName())
	}
	if r.DNSHostName != "dc01.corp.example.com" {
		t.Errorf("dnsHostName : %q", r.DNSHostName)
	}
	if r.DomainFunctionality.String() != "Windows Server 2016" || r.DCFunctionality.String() != "Windows Server 2025" {
		t.Errorf("niveaux : %s / %s", r.DomainFunctionality, r.DCFunctionality)
	}
	if !r.IsActiveDirectory() || r.IsReadOnlyDC() || !r.SupportsSigning() || !r.IsGlobalCatalogReady || r.HighestCommittedUSN != 1234567 {
		t.Errorf("capacités : %+v", r)
	}
	if got := r.ApplicationPartitions(); len(got) != 2 || !strings.HasPrefix(got[0], "DC=DomainDnsZones") {
		t.Errorf("partitions applicatives : %v", got)
	}
	if r.ClockSkew < -2*time.Second || r.ClockSkew > 2*time.Second {
		t.Errorf("décalage d'horloge inattendu : %s", r.ClockSkew)
	}
	warnings, err := r.Check()
	if err != nil || len(warnings) != 0 {
		t.Errorf("Check : %v, %v", warnings, err)
	}

	srv.mu.Lock()
	req := srv.requests[len(srv.requests)-1]
	srv.mu.Unlock()
	if req.base != "" || len(req.attrs) != len(rootDSEAttributes) {
		t.Errorf("requête RootDSE inattendue : %+v", req)
	}
}

func TestRootDSECheckWarningsAndErrors(t *testing.T) {
	parse := func(attrs map[string][]string, local time.Time) *RootDSE {
		t.Helper()
		r, err := parseRootDSE(&goldap.Entry{Attributes: toAttrs(attrs)}, local)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	now := time.Now()

	// RODC + non synchronisé + horloge décalée de 10 minutes.
	attrs := rootDSEEntry(now, capPartialSecrets)
	attrs["isSynchronized"] = []string{"FALSE"}
	r := parse(attrs, now.Add(-10*time.Minute))
	warnings, err := r.Check()
	if err != nil || len(warnings) != 3 {
		t.Fatalf("avertissements attendus : %v, %v", warnings, err)
	}
	if r.ClockSkew < 9*time.Minute {
		t.Errorf("décalage : %s", r.ClockSkew)
	}

	// AD LDS : refusé.
	if _, err := parse(rootDSEEntry(now, capADLDS), now).Check(); err == nil {
		t.Error("AD LDS doit être refusé")
	}
	// Contrôle SD_FLAGS non annoncé : refusé.
	attrs = rootDSEEntry(now)
	attrs["supportedControl"] = []string{goldap.ControlTypePaging}
	if _, err := parse(attrs, now).Check(); err == nil || !strings.Contains(err.Error(), "1.2.840.113556.1.4.801") {
		t.Errorf("SD_FLAGS absent : %v", err)
	}
	// Niveau fonctionnel illisible.
	attrs = rootDSEEntry(now)
	attrs["domainFunctionality"] = []string{"sept"}
	if _, err := parseRootDSE(&goldap.Entry{Attributes: toAttrs(attrs)}, now); err == nil {
		t.Error("niveau invalide accepté")
	}
}

func toAttrs(m map[string][]string) []*goldap.EntryAttribute {
	out := make([]*goldap.EntryAttribute, 0, len(m))
	for k, v := range m {
		out = append(out, goldap.NewEntryAttribute(k, v))
	}
	return out
}

func TestParseGeneralizedTime(t *testing.T) {
	want := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	for _, in := range []string{"20261210153000.0Z", "20261210153000Z", "20261210163000.0+0100"} {
		got, err := ParseGeneralizedTime(in)
		if err != nil || !got.Equal(want) {
			t.Errorf("%s → %v, %v", in, got, err)
		}
	}
	if _, err := ParseGeneralizedTime("10/12/2026"); err == nil {
		t.Error("format invalide accepté")
	}
}

func TestDNToDNSName(t *testing.T) {
	for in, want := range map[string]string{
		"DC=corp,DC=example,DC=com":          "corp.example.com",
		"CN=Users,DC=Corp,DC=Example,DC=COM": "corp.example.com",
		"":                                   "",
		"pas un DN":                          "",
	} {
		if got := DNToDNSName(in); got != want {
			t.Errorf("DNToDNSName(%q) = %q ; attendu %q", in, got, want)
		}
	}
	if FunctionalLevel(42).String() != "inconnu (42)" {
		t.Error("niveau inconnu")
	}
}
