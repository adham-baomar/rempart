// internal/model/model_test.go
package model

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestFileTime(t *testing.T) {
	if FileTimeToTime(0) != nil || FileTimeToTime(math.MaxInt64) != nil || FileTimeToTime(-1) != nil {
		t.Error("0, MaxInt64 et négatif doivent signifier « jamais »")
	}
	// 1er janvier 1970 = 116444736000000000 en FILETIME.
	if got := FileTimeToTime(116444736000000000); got == nil || !got.Equal(time.Unix(0, 0)) {
		t.Errorf("epoch Unix : %v", got)
	}
	want := time.Date(2026, 12, 10, 15, 30, 0, 123456700, time.UTC)
	if got := FileTimeToTime(TimeToFileTime(want)); got == nil || !got.Equal(want) {
		t.Errorf("aller-retour : %v", got)
	}
}

func TestIntervalToDuration(t *testing.T) {
	// maxPwdAge = 42 jours.
	if d := IntervalToDuration(-36288000000000); d != 42*24*time.Hour {
		t.Errorf("42 jours : %s", d)
	}
	if IntervalToDuration(math.MinInt64) != 0 || IntervalToDuration(0) != 0 {
		t.Error("« jamais » doit valoir 0")
	}
	// lockoutDuration = 30 minutes.
	if d := IntervalToDuration(-18000000000); d != 30*time.Minute {
		t.Errorf("30 minutes : %s", d)
	}
}

func TestUACFlags(t *testing.T) {
	uac := UACNormalAccount | UACDontExpirePassword | UACDontReqPreauth | 0x40000000
	got := UACFlagNames(uac)
	want := []string{"NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD", "DONT_REQ_PREAUTH", "0x40000000"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("UACFlagNames = %v", got)
	}
	c := Computer{Account: Account{UserAccountControl: UACServerTrustAccount | UACTrustedForDelegation}}
	if !c.IsDomainController() || c.IsReadOnlyDC() || !c.HasUAC(UACTrustedForDelegation) {
		t.Error("détection DC")
	}
}

func TestGroupScope(t *testing.T) {
	cases := map[uint32]string{
		0x80000002: "global",
		0x80000004: "domain_local",
		0x80000008: "universal",
		0x80000005: "builtin_local",
		0x00000002: "global",
	}
	for gt, want := range cases {
		if got := GroupScope(gt); got != want {
			t.Errorf("GroupScope(%#x) = %s ; attendu %s", gt, got, want)
		}
	}
}

func TestEncryptionTypes(t *testing.T) {
	u := func(v uint32) *uint32 { return &v }
	cases := []struct {
		v        *uint32
		rc4, des bool
	}{
		{nil, true, false},         // attribut absent : comportement historique
		{u(0), true, false},        // nul : idem
		{u(0x18), false, false},    // AES uniquement
		{u(0x1C), true, false},     // RC4 + AES
		{u(0x80018), false, false}, // AES + bit de fonctionnalité
		{u(0x03), false, true},     // DES uniquement
		{u(0x10000), true, false},  // seulement des bits de fonctionnalité
	}
	for _, c := range cases {
		if RC4Allowed(c.v) != c.rc4 || DESAllowed(c.v) != c.des {
			t.Errorf("%v : RC4=%v DES=%v", c.v, RC4Allowed(c.v), DESAllowed(c.v))
		}
	}
	if got := EncryptionTypeNames(0x1C); strings.Join(got, ",") != "RC4-HMAC,AES128-CTS-HMAC-SHA1-96,AES256-CTS-HMAC-SHA1-96" {
		t.Errorf("noms : %v", got)
	}
}

func sampleSnapshot() *Snapshot {
	ts := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	enc := uint32(0x18)
	domSID := winsec.MustParseSIDString("S-1-5-21-1004355036-1177252739-682049154")
	return &Snapshot{
		Meta: Meta{
			ToolVersion: "v0.1.0",
			StartedAt:   ts,
			Duration:    3 * time.Second,
			Connection:  Connection{DC: "dc01.corp.example.com", Transport: "ldaps", TLSVerified: true, AuthMethod: "kerberos", Identity: `u:CORP\audit`, ChannelBinding: true},
			Sources:     []string{SourceLDAP, SourceLDAPSD},
			Stats:       map[string]int{"users": 1},
		},
		Domain: Domain{
			Object:         Object{DN: "DC=corp,DC=example,DC=com", GUID: winsec.MustParseGUID("11111111-2222-3333-4444-555555555555")},
			DNSName:        "corp.example.com",
			SID:            domSID,
			PasswordPolicy: PasswordPolicy{MinLength: 12, MaxAge: 42 * 24 * time.Hour, Properties: PwdPropComplex},
		},
		Users: []User{{
			Principal: Principal{
				Object:         Object{DN: "CN=svc_sql,OU=Services,DC=corp,DC=example,DC=com", GUID: winsec.MustParseGUID("0e10c968-78fb-11d2-90d4-00c04f79dc55"), SecurityDescriptor: []byte{1, 0, 4, 0x8c}},
				SID:            domSID.WithRID(1104),
				SAMAccountName: "svc_sql",
				AdminCount:     true,
				MemberOf:       []string{"CN=Domain Admins,CN=Users,DC=corp,DC=example,DC=com"},
			},
			Account: Account{
				UserAccountControl:       UACNormalAccount | UACDontExpirePassword,
				Enabled:                  true,
				ServicePrincipalNames:    []string{"MSSQLSvc/sql01.corp.example.com:1433"},
				PrimaryGroupID:           513,
				PwdLastSet:               &ts,
				SupportedEncryptionTypes: &enc,
			},
		}},
	}
}

func TestSnapshotJSONRoundTrip(t *testing.T) {
	in := sampleSnapshot()
	var buf bytes.Buffer
	if err := in.WriteJSON(&buf, true); err != nil {
		t.Fatal(err)
	}
	if in.SchemaVersion != SchemaVersion {
		t.Error("WriteJSON doit renseigner schema_version")
	}
	text := buf.String()
	for _, want := range []string{`"sid": "S-1-5-21-1004355036-1177252739-682049154-1104"`, `"object_guid": "0e10c968-78fb-11d2-90d4-00c04f79dc55"`, `"security_descriptor": "AQAEjA=="`} {
		if !strings.Contains(text, want) {
			t.Errorf("JSON sans %s", want)
		}
	}
	out, err := ReadSnapshot(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		a, _ := json.Marshal(in)
		b, _ := json.Marshal(out)
		t.Fatalf("aller-retour différent :\n%s\n%s", a, b)
	}
	u := out.Users[0]
	if u.RID() != 1104 || u.PasswordAgeDays(u.PwdLastSet.Add(48*time.Hour)) != 2 || u.Key() != "0e10c968-78fb-11d2-90d4-00c04f79dc55" {
		t.Errorf("méthodes : RID=%d", u.RID())
	}
	if !out.Meta.HasSource(SourceLDAPSD) || out.Meta.HasSource(SourceRPCCA) {
		t.Error("HasSource")
	}
	if !out.Domain.PasswordPolicy.Complexity() || out.Domain.PasswordPolicy.ReversibleEncryption() {
		t.Error("politique de mots de passe")
	}
}

func TestReadSnapshotVersions(t *testing.T) {
	for _, c := range []struct{ doc, want string }{
		{`{"users":[]}`, "schema_version"},
		{`{"schema_version":99}`, "plus récent"},
		{`{"schema_version":-1}`, "plus pris en charge"},
		{`pas du json`, "lecture du snapshot"},
	} {
		if _, err := ReadSnapshot(strings.NewReader(c.doc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s → %v", c.doc, err)
		}
	}
}

func TestObjectKeyFallback(t *testing.T) {
	if (Object{DN: "CN=x"}).Key() != "CN=x" {
		t.Error("sans GUID, la clé est le DN")
	}
	var a Account
	if a.PasswordAgeDays(time.Now()) != -1 {
		t.Error("pwdLastSet inconnu")
	}
}

func TestSchemaIndexNilAndFallback(t *testing.T) {
	var s *Schema
	ix := s.Index()
	if ix.Name(winsec.RightDSReplicationGetChangesAll) != "DS-Replication-Get-Changes-All" {
		t.Error("sans schéma, la table intégrée de winsec doit nommer le GUID")
	}
	g := winsec.MustParseGUID("11111111-2222-3333-4444-555555555555")
	if ix.Name(g) != g.String() || ix.Kind(g) != GUIDUnknown {
		t.Error("un GUID inconnu est rendu sous forme textuelle")
	}
	if got := ix.CoveringObjectTypes(g); len(got) != 1 {
		t.Errorf("sans jeu de propriétés, seul l'attribut couvre : %v", got)
	}
}
