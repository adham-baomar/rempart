// internal/winsec/fuzz_parsers_test.go
//
// Fuzzing des analyseurs d'éléments isolés (SID, GUID, ACE, ACL) : ils lisent
// des octets issus de l'annuaire et ne doivent jamais paniquer ni lire hors
// du tampon.
package winsec

import "testing"

func FuzzParseSID(f *testing.F) {
	f.Add([]byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0})
	f.Add([]byte{1, 15, 0, 0, 0, 0, 0, 5})
	f.Fuzz(func(t *testing.T, b []byte) {
		sid, n, err := ParseSID(b)
		if err != nil {
			return
		}
		if n < 0 || n > len(b) {
			t.Fatalf("longueur lue hors tampon : %d pour %d octets", n, len(b))
		}
		_ = sid.String()
	})
}

func FuzzParseACLAndACE(f *testing.F) {
	f.Add([]byte{4, 0, 8, 0, 0, 0, 0, 0})
	f.Add([]byte{0, 0, 20, 0, 0, 0, 0, 0x10, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, n, err := ParseACL(b); err == nil && (n < 0 || n > len(b)) {
			t.Fatalf("ACL : longueur lue hors tampon : %d pour %d octets", n, len(b))
		}
		if _, n, err := ParseACE(b); err == nil && (n < 0 || n > len(b)) {
			t.Fatalf("ACE : longueur lue hors tampon : %d pour %d octets", n, len(b))
		}
		_, _ = GUIDFromBytes(b)
		_, _ = ParseGUID(string(b))
		_, _ = ParseSIDString(string(b))
	})
}
