// internal/collector/ldap/infra_test.go
package ldap

import (
	"encoding/binary"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func dnsProp(id uint32, data ...byte) []byte {
	v := make([]byte, 20)
	binary.LittleEndian.PutUint32(v[0:], uint32(len(data)))
	binary.LittleEndian.PutUint32(v[16:], id)
	return append(append(v, data...), 0)
}

func TestDNSAllowUpdate(t *testing.T) {
	for _, tc := range []struct {
		values [][]byte
		want   int
	}{
		{[][]byte{dnsProp(1, 1, 0, 0, 0), dnsProp(2, 2)}, model.DNSUpdateSecure},
		{[][]byte{dnsProp(2, 1)}, model.DNSUpdateAll},
		{[][]byte{dnsProp(2, 0, 0, 0, 0)}, model.DNSUpdateNone},
		{[][]byte{dnsProp(2, 9)}, model.DNSUpdateUnknown},
		{[][]byte{{1, 2, 3}}, model.DNSUpdateUnknown},
		{nil, model.DNSUpdateUnknown},
	} {
		if got := dnsAllowUpdate(tc.values); got != tc.want {
			t.Errorf("%v : %d, attendu %d", tc.values, got, tc.want)
		}
	}
}

func TestDSASignatureChange(t *testing.T) {
	meta := func(name, when string) string {
		return "<DS_REPL_ATTR_META_DATA>\n\t<pszAttributeName>" + name + "</pszAttributeName>\n\t<dwVersion>3</dwVersion>\n\t<ftimeLastOriginatingChange>" + when + "</ftimeLastOriginatingChange>\n</DS_REPL_ATTR_META_DATA>\n\x00"
	}
	got := dsaSignatureChange([]string{meta("objectClass", "2020-01-01T00:00:00Z"), "pas du XML", meta("dSASignature", "2026-12-01T10:00:00Z")})
	if got == nil || got.Format("2006-01-02") != "2026-12-01" {
		t.Errorf("date %v", got)
	}
	if dsaSignatureChange([]string{meta("objectClass", "2020-01-01T00:00:00Z")}) != nil {
		t.Error("sans dSASignature : pas de date")
	}
}
