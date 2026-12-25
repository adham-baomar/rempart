// internal/collector/ldap/pwdmeta_test.go
package ldap

import "testing"

func TestPasswordMetadata(t *testing.T) {
	entry := func(name, at string) string {
		return "<DS_REPL_ATTR_META_DATA>\n\t<pszAttributeName>" + name + "</pszAttributeName>\n\t<ftimeLastOriginatingChange>" + at + "</ftimeLastOriginatingChange>\n</DS_REPL_ATTR_META_DATA>\n\x00"
	}
	m := passwordMetadata([]string{entry("sn", "2020-01-01T00:00:00Z"), entry("unicodePwd", "2024-03-01T10:00:00Z"),
		entry("pwdLastSet", "2026-12-01T08:30:00Z"), "pas du XML"})
	if m.UnicodePwdChanged == nil || m.UnicodePwdChanged.Year() != 2024 || m.PwdLastSetChanged == nil || m.PwdLastSetChanged.Year() != 2026 {
		t.Fatalf("%+v", m)
	}
	if m := passwordMetadata([]string{entry("unicodePwd", "1601-01-01T00:00:00Z")}); m.UnicodePwdChanged != nil {
		t.Error("date nulle retenue")
	}
}
