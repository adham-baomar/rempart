// internal/collector/ldap/collect_test.go
//
// Collecte des objets sur un faux domaine « corp.test » servi par le faux
// serveur LDAP : domaine, utilisateurs (dont gMSA), groupe de 2200 membres lu
// par plages, contrôleur de domaine avec LAPS, valeurs binaires et invalides.
package ldap

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const (
	testDomainDN = "DC=corp,DC=test"
	testConfigDN = "CN=Configuration,DC=corp,DC=test"
	testDomSID   = "S-1-5-21-1004355036-1177252739-682049154"
)

var testPwdLastSet = time.Date(2025, 6, 1, 8, 0, 0, 0, time.UTC)

func testRootDSE() *RootDSE {
	return &RootDSE{
		DefaultNamingContext:       testDomainDN,
		ConfigurationNamingContext: testConfigDN,
		SchemaNamingContext:        "CN=Schema," + testConfigDN,
		RootDomainNamingContext:    testDomainDN,
		DomainFunctionality:        7,
		ForestFunctionality:        7,
	}
}

func sidBytes(rid uint32) string {
	return string(winsec.MustParseSIDString(testDomSID).WithRID(rid).Bytes())
}

func guidBytes(n int) string {
	g := winsec.MustParseGUID(fmt.Sprintf("00000000-0000-0000-0000-%012d", n))
	return string(g[:])
}

func ft(t time.Time) string { return strconv.FormatInt(model.TimeToFileTime(t), 10) }

func memberDNs(from, to int) []string {
	out := make([]string, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, fmt.Sprintf("CN=u%04d,OU=Users,DC=corp,DC=test", i))
	}
	return out
}

// fakeDomain répond aux requêtes de collecte comme le ferait un DC.
func fakeDomain(t *testing.T) *fakeServer {
	t.Helper()
	srv := newFakeServer(t, listenLocal(t))
	srv.handler = func(req fakeRequest) ([]fakeEntry, []goldap.Control) {
		withSD := goldap.FindControl(req.controls, goldap.ControlTypeMicrosoftSDFlags) != nil
		sd := func(m map[string][]string) map[string][]string {
			if withSD {
				m["nTSecurityDescriptor"] = []string{"\x01\x00\x04\x8c"}
			}
			return m
		}
		switch {
		case req.base == testDomainDN && strings.Contains(req.filter, "objectClass=domain"):
			return []fakeEntry{{dn: testDomainDN, attrs: sd(map[string][]string{
				"objectGUID": {guidBytes(1)}, "objectSid": {string(winsec.MustParseSIDString(testDomSID).Bytes())},
				"name": {"corp"}, "whenCreated": {"20200101120000.0Z"},
				"ms-DS-MachineAccountQuota": {"10"}, "minPwdLength": {"7"}, "pwdHistoryLength": {"24"},
				"maxPwdAge": {"-36288000000000"}, "minPwdAge": {"-864000000000"}, "pwdProperties": {"1"},
				"lockoutThreshold": {"0"}, "lockoutDuration": {"-18000000000"}, "lockOutObservationWindow": {"-18000000000"},
			})}}, nil

		case strings.HasPrefix(req.base, "CN=Partitions,") && strings.Contains(req.filter, "crossRef"):
			return []fakeEntry{{dn: "CN=CORP,CN=Partitions," + testConfigDN, attrs: map[string][]string{"nETBIOSName": {"CORP"}}}}, nil

		case strings.Contains(req.filter, "objectCategory=person"):
			return []fakeEntry{
				{dn: "CN=svc_sql,OU=Services,DC=corp,DC=test", attrs: sd(map[string][]string{
					"objectGUID": {guidBytes(1104)}, "objectSid": {sidBytes(1104)}, "sAMAccountName": {"svc_sql"},
					"objectClass":          {"top", "person", "organizationalPerson", "user"},
					"userAccountControl":   {"66048"}, // NORMAL_ACCOUNT | DONT_EXPIRE_PASSWORD
					"servicePrincipalName": {"MSSQLSvc/sql01.corp.test:1433"},
					"primaryGroupID":       {"513"}, "adminCount": {"1"},
					"pwdLastSet": {ft(testPwdLastSet)}, "accountExpires": {"9223372036854775807"},
					"memberOf;range=0-1":            {"CN=Domain Admins,CN=Users,DC=corp,DC=test", "CN=Backup Operators,CN=Builtin,DC=corp,DC=test"},
					"msDS-SupportedEncryptionTypes": {"28"}, "msDS-KeyVersionNumber": {"5"},
				})},
				{dn: "CN=gmsa_web,CN=Managed Service Accounts,DC=corp,DC=test", attrs: sd(map[string][]string{
					"objectGUID": {guidBytes(1200)}, "objectSid": {sidBytes(1200)}, "sAMAccountName": {"gmsa_web$"},
					"objectClass":             {"top", "person", "organizationalPerson", "user", "computer", "msDS-GroupManagedServiceAccount"},
					"userAccountControl":      {"4096"},
					"msDS-GroupMSAMembership": {"\x01\x00\x04\x80"},
				})},
				{dn: "CN=broken,OU=Users,DC=corp,DC=test", attrs: map[string][]string{ // sans SD, SID invalide
					"objectGUID": {guidBytes(1300)}, "objectSid": {"\x01\x05\x00"}, "sAMAccountName": {"broken"},
					"userAccountControl": {"514"}, // compte désactivé
				}},
			}, nil

		case req.base == "CN=svc_sql,OU=Services,DC=corp,DC=test" && len(req.attrs) == 1 && strings.HasPrefix(req.attrs[0], "memberOf;range=2-"):
			return []fakeEntry{{dn: req.base, attrs: map[string][]string{"memberOf;range=2-*": {"CN=SQL Admins,OU=Groups,DC=corp,DC=test"}}}}, nil

		case strings.Contains(req.filter, "objectClass=group"):
			return []fakeEntry{
				{dn: "CN=Domain Admins,CN=Users,DC=corp,DC=test", attrs: sd(map[string][]string{
					"objectGUID": {guidBytes(512)}, "objectSid": {sidBytes(512)}, "sAMAccountName": {"Domain Admins"},
					"groupType": {"-2147483646"}, "adminCount": {"1"},
					"member": {"CN=Administrator,CN=Users,DC=corp,DC=test", "CN=svc_sql,OU=Services,DC=corp,DC=test"},
				})},
				{dn: "CN=All Staff,OU=Groups,DC=corp,DC=test", attrs: sd(map[string][]string{
					"objectGUID": {guidBytes(3000)}, "objectSid": {sidBytes(3000)}, "sAMAccountName": {"All Staff"},
					"groupType":           {"-2147483640"}, // universel de sécurité
					"member;range=0-1499": memberDNs(0, 1500),
				})},
			}, nil

		case req.base == "CN=All Staff,OU=Groups,DC=corp,DC=test" && len(req.attrs) == 1:
			// Plages suivantes : 1500-2999 annoncée comme bornée, puis la fin.
			switch req.attrs[0] {
			case "member;range=1500-*":
				return []fakeEntry{{dn: req.base, attrs: map[string][]string{"member;range=1500-1999": memberDNs(1500, 2000)}}}, nil
			case "member;range=2000-*":
				return []fakeEntry{{dn: req.base, attrs: map[string][]string{"member;range=2000-*": memberDNs(2000, 2200)}}}, nil
			}
			return nil, nil

		case strings.Contains(req.filter, "objectCategory=computer"):
			lapsExp := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
			return []fakeEntry{{dn: "CN=DC01,OU=Domain Controllers,DC=corp,DC=test", attrs: sd(map[string][]string{
				"objectGUID": {guidBytes(1000)}, "objectSid": {sidBytes(1000)}, "sAMAccountName": {"DC01$"},
				"userAccountControl": {"532480"}, // SERVER_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION
				"dNSHostName":        {"DC01.corp.test"}, "operatingSystem": {"Windows Server 2025 Datacenter"},
				"primaryGroupID":                {"516"},
				"msLAPS-PasswordExpirationTime": {ft(lapsExp)},
				"ms-Mcs-AdmPwdExpirationTime":   {ft(lapsExp.Add(-time.Hour))},
				"msDS-KeyCredentialLink":        {"B:828:0002...", "B:828:0002..."},
			})}}, nil
		}
		return nil, nil
	}
	return srv
}

func TestCollectDomain(t *testing.T) {
	conn := dialFake(t, fakeDomain(t))
	d, warnings, err := conn.CollectDomain(context.Background(), testRootDSE(), CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("avertissements : %v", warnings)
	}
	if d.SID.String() != testDomSID || d.DNSName != "corp.test" || d.NetBIOSName != "CORP" || d.MachineAccountQuota != 10 {
		t.Errorf("domaine : %+v", d)
	}
	p := d.PasswordPolicy
	if p.MinLength != 7 || p.HistoryLength != 24 || p.MaxAge != 42*24*time.Hour || p.MinAge != 24*time.Hour ||
		!p.Complexity() || p.LockoutThreshold != 0 || p.LockoutDuration != 30*time.Minute {
		t.Errorf("politique : %+v", p)
	}
	if d.FunctionalLevelLabel != "Windows Server 2016" || d.SecurityDescriptor == nil || d.WhenCreated == nil {
		t.Errorf("niveau / SD / date : %q %v %v", d.FunctionalLevelLabel, d.SecurityDescriptor, d.WhenCreated)
	}
}

func TestCollectUsers(t *testing.T) {
	conn := dialFake(t, fakeDomain(t))
	users, warnings, err := conn.CollectUsers(context.Background(), testRootDSE(), CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 {
		t.Fatalf("%d utilisateurs", len(users))
	}
	svc := users[0]
	if svc.SID.String() != testDomSID+"-1104" || svc.RID() != 1104 || !svc.Enabled || !svc.AdminCount ||
		!svc.HasUAC(model.UACDontExpirePassword) || svc.PrimaryGroupID != 513 {
		t.Errorf("svc_sql : %+v", svc)
	}
	if svc.PwdLastSet == nil || !svc.PwdLastSet.Equal(testPwdLastSet) || svc.AccountExpires != nil {
		t.Errorf("dates : %v / %v", svc.PwdLastSet, svc.AccountExpires)
	}
	if len(svc.MemberOf) != 3 || svc.MemberOf[2] != "CN=SQL Admins,OU=Groups,DC=corp,DC=test" {
		t.Errorf("memberOf (avec plage) : %v", svc.MemberOf)
	}
	if svc.SupportedEncryptionTypes == nil || *svc.SupportedEncryptionTypes != 28 || !model.RC4Allowed(svc.SupportedEncryptionTypes) {
		t.Errorf("chiffrements : %v", svc.SupportedEncryptionTypes)
	}
	if svc.KeyVersionNumber == nil || *svc.KeyVersionNumber != 5 {
		t.Errorf("version de clé : %v", svc.KeyVersionNumber)
	}
	if users[1].ManagedServiceAccount != "gmsa" || users[0].ManagedServiceAccount != "" {
		t.Errorf("gMSA : %q", users[1].ManagedServiceAccount)
	}
	if string(users[1].GroupMSAMembership) != "\x01\x00\x04\x80" || users[0].GroupMSAMembership != nil {
		t.Errorf("msDS-GroupMSAMembership : %x / %x", users[1].GroupMSAMembership, users[0].GroupMSAMembership)
	}
	broken := users[2]
	if broken.Enabled || !broken.SID.IsZero() {
		t.Errorf("compte invalide : %+v", broken)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "CN=broken") || !strings.Contains(joined, "1 objet(s) sur 3 sans nTSecurityDescriptor") {
		t.Errorf("avertissements attendus : %v", warnings)
	}
}

func TestCollectGroupsWithRange(t *testing.T) {
	srv := fakeDomain(t)
	conn := dialFake(t, srv)
	groups, warnings, err := conn.CollectGroups(context.Background(), testRootDSE(), CollectOptions{SecurityDescriptors: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("avertissements : %v", warnings)
	}
	da, staff := groups[0], groups[1]
	if da.Scope != "global" || !da.Security || len(da.Members) != 2 || da.RID() != 512 {
		t.Errorf("Domain Admins : %+v", da)
	}
	if staff.Scope != "universal" || len(staff.Members) != 2200 {
		t.Fatalf("All Staff : portée %s, %d membres (2200 attendus)", staff.Scope, len(staff.Members))
	}
	seen := map[string]bool{}
	for _, m := range staff.Members {
		if seen[m] {
			t.Fatalf("membre en double : %s", m)
		}
		seen[m] = true
	}
}

func TestCollectComputers(t *testing.T) {
	conn := dialFake(t, fakeDomain(t))
	comps, _, err := conn.CollectComputers(context.Background(), testRootDSE(), CollectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 1 {
		t.Fatalf("%d ordinateurs", len(comps))
	}
	dc := comps[0]
	if !dc.IsDomainController() || !dc.HasUAC(model.UACTrustedForDelegation) || dc.DNSHostName != "dc01.corp.test" {
		t.Errorf("DC : %+v", dc)
	}
	if dc.LAPSKind != "windows" || dc.LAPSExpiration == nil || dc.LAPSExpiration.Month() != 12 {
		t.Errorf("LAPS : %s %v", dc.LAPSKind, dc.LAPSExpiration)
	}
	if dc.KeyCredentialLinks != 2 || dc.SecurityDescriptor != nil {
		t.Errorf("KeyCredentialLink / SD sans option : %d %v", dc.KeyCredentialLinks, dc.SecurityDescriptor)
	}
}

func TestParseRangedName(t *testing.T) {
	cases := []struct {
		in         string
		base       string
		start, end int
		ok         bool
	}{
		{"member;range=0-1499", "member", 0, 1499, true},
		{"member;Range=1500-*", "member", 1500, -1, true},
		{"memberOf", "", 0, 0, false},
		{"member;range=10-5", "", 0, 0, false},
		{"member;range=x-*", "", 0, 0, false},
	}
	for _, c := range cases {
		b, s, e, ok := parseRangedName(c.in)
		if ok != c.ok || (ok && (b != c.base || s != c.start || e != c.end)) {
			t.Errorf("%s → %s %d %d %v", c.in, b, s, e, ok)
		}
	}
}

func TestUint32SignedValues(t *testing.T) {
	e := goldap.NewEntry("CN=x", map[string][]string{"groupType": {"-2147483646"}, "bad": {"99999999999"}, "nan": {"abc"}})
	r := newAttrReader(e)
	if v, ok := r.uint32v("groupType"); !ok || v != 0x80000002 {
		t.Errorf("groupType signé : %#x %v", v, ok)
	}
	if _, ok := r.uint32v("bad"); ok {
		t.Error("valeur hors 32 bits acceptée")
	}
	if _, ok := r.int64v("nan"); ok || len(r.errs) != 2 {
		t.Errorf("erreurs mémorisées : %v", r.errs)
	}
}
