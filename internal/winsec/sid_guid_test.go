// internal/winsec/sid_guid_test.go
package winsec

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSIDKnownVectors(t *testing.T) {
	cases := []struct{ hex, str string }{
		{"010100000000000100000000", "S-1-1-0"},              // Everyone
		{"01010000000000050b000000", "S-1-5-11"},             // Authenticated Users
		{"01020000000000052000000020020000", "S-1-5-32-544"}, // BUILTIN\Administrators
		{"010500000000000515000000dc3ddd3b83732b46823ea728" + "00020000", "S-1-5-21-1004355036-1177252739-682049154-512"},
	}
	for _, c := range cases {
		raw := mustHex(t, c.hex)
		sid, err := SIDFromBytes(raw)
		if err != nil {
			t.Fatalf("%s : %v", c.str, err)
		}
		if sid.String() != c.str {
			t.Errorf("%s → %s ; attendu %s", c.hex, sid, c.str)
		}
		if !bytes.Equal(sid.Bytes(), raw) {
			t.Errorf("%s : Bytes() = %x", c.str, sid.Bytes())
		}
		parsed, err := ParseSIDString(c.str)
		if err != nil || !parsed.Equal(sid) {
			t.Errorf("ParseSIDString(%s) = %v, %v", c.str, parsed, err)
		}
	}
}

func TestSIDDomainHelpers(t *testing.T) {
	admin := MustParseSIDString("S-1-5-21-1004355036-1177252739-682049154-500")
	if admin.RID() != 500 || !admin.IsDomainSID() {
		t.Fatalf("RID/IsDomainSID : %d %v", admin.RID(), admin.IsDomainSID())
	}
	dom, ok := admin.Domain()
	if !ok || dom.String() != "S-1-5-21-1004355036-1177252739-682049154" {
		t.Fatalf("Domain() = %s, %v", dom, ok)
	}
	if da := dom.WithRID(512); da.String() != "S-1-5-21-1004355036-1177252739-682049154-512" {
		t.Errorf("WithRID : %s", da)
	}
	if len(dom.SubAuthorities) != 4 {
		t.Error("WithRID a modifié le SID de domaine")
	}
	if _, ok := MustParseSIDString("S-1-5-32-544").Domain(); ok {
		t.Error("un SID BUILTIN n'a pas de domaine")
	}
	if _, ok := dom.Domain(); ok {
		t.Error("un SID de domaine sans RID n'est pas un compte")
	}
}

func TestSIDLargeAuthority(t *testing.T) {
	s := SID{Authority: 0x0000_0100_0000_0000, SubAuthorities: []uint32{1}}
	if s.String() != "S-1-0x010000000000-1" {
		t.Errorf("autorité 48 bits : %s", s)
	}
	back, err := ParseSIDString(s.String())
	if err != nil || !back.Equal(s) {
		t.Errorf("aller-retour : %v, %v", back, err)
	}
}

func TestSIDParseErrors(t *testing.T) {
	bad := [][]byte{
		nil,
		mustHex(t, "0101000000000001"),         // tronqué
		mustHex(t, "020100000000000100000000"), // révision 2
		append([]byte{1, 16, 0, 0, 0, 0, 0, 5}, make([]byte, 64)...), // 16 sous-autorités
	}
	for _, b := range bad {
		if _, _, err := ParseSID(b); !errors.Is(err, ErrInvalidSID) {
			t.Errorf("%x accepté (%v)", b, err)
		}
	}
	if _, err := SIDFromBytes(mustHex(t, "010100000000000100000000ff")); err == nil {
		t.Error("octets en trop acceptés")
	}
	// ParseSID tolère les octets suivants (SID dans une ACE) et renvoie la taille lue.
	if _, n, err := ParseSID(mustHex(t, "010100000000000100000000ffff")); err != nil || n != 12 {
		t.Errorf("ParseSID dans un tampon : n=%d, %v", n, err)
	}
	for _, s := range []string{"", "S-1", "X-1-5", "S-2-5-21", "S-1-5-abc", "S-1-5-4294967296", "S-1-0x1000000000000-1"} {
		if _, err := ParseSIDString(s); err == nil {
			t.Errorf("%q accepté", s)
		}
	}
}

func TestSIDJSON(t *testing.T) {
	type doc struct {
		SID  SID   `json:"sid"`
		List []SID `json:"list"`
	}
	in := doc{SID: MustParseSIDString("S-1-5-18"), List: []SID{MustParseSIDString("S-1-1-0")}}
	b, err := json.Marshal(in)
	if err != nil || string(b) != `{"sid":"S-1-5-18","list":["S-1-1-0"]}` {
		t.Fatalf("JSON : %s, %v", b, err)
	}
	var out doc
	if err := json.Unmarshal(b, &out); err != nil || !out.SID.Equal(in.SID) || !out.List[0].Equal(in.List[0]) {
		t.Fatalf("relecture : %+v, %v", out, err)
	}
	var empty doc
	if err := json.Unmarshal([]byte(`{"sid":""}`), &empty); err != nil || !empty.SID.IsZero() {
		t.Errorf("SID vide : %v", err)
	}
}

func TestGUIDKnownVector(t *testing.T) {
	// Extended right « Certificate-Enrollment » tel que stocké dans une ACE.
	raw := mustHex(t, "68c9100efb78d21190d400c04f79dc55")
	g, err := GUIDFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	if g.String() != "0e10c968-78fb-11d2-90d4-00c04f79dc55" {
		t.Fatalf("String() = %s", g)
	}
	for _, s := range []string{"0e10c968-78fb-11d2-90d4-00c04f79dc55", "{0E10C968-78FB-11D2-90D4-00C04F79DC55}"} {
		p, err := ParseGUID(s)
		if err != nil || p != g {
			t.Errorf("ParseGUID(%s) = %x, %v", s, p[:], err)
		}
	}
	b, _ := json.Marshal(g)
	var back GUID
	if err := json.Unmarshal(b, &back); err != nil || back != g {
		t.Errorf("JSON : %s, %v", b, err)
	}
}

func TestGUIDErrors(t *testing.T) {
	if _, err := GUIDFromBytes(make([]byte, 15)); !errors.Is(err, ErrInvalidGUID) {
		t.Error("15 octets acceptés")
	}
	for _, s := range []string{"", "0e10c968-78fb-11d2-90d4", "0e10c968x78fb-11d2-90d4-00c04f79dc55", "ze10c968-78fb-11d2-90d4-00c04f79dc55"} {
		if _, err := ParseGUID(s); err == nil {
			t.Errorf("%q accepté", s)
		}
	}
	if !(GUID{}).IsZero() {
		t.Error("GUID nul")
	}
}
