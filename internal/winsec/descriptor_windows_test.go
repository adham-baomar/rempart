// internal/winsec/descriptor_windows_test.go
//
// Oracle Windows : l'API native (ConvertStringSecurityDescriptorToSecurityDescriptor)
// produit le binaire, puis le parseur de Rempart le décode et le réencode. Le
// test vérifie que les octets sont identiques, que Windows relit notre encodage
// avec le même SDDL, et que notre rendu SDDL est celui de Windows.
//
// Il ne s'exécute que sous Windows : go test ./internal/winsec/
package winsec

import (
	"bytes"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Descripteurs représentatifs d'objets AD : uniquement des alias universels,
// pour que le SDDL ne dépende pas du domaine de la machine de test.
var windowsSDDLCases = []string{
	"O:BAG:SYD:PAI(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)(OA;CIID;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;BA)",
	"O:SYG:SYD:AI(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;AU)(OA;;CR;a05b8cc2-17bc-4802-a710-e7c15ab866a2;;AU)(A;;LCRPLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)",
	"O:BAG:BAD:(OD;;WP;5b47d60f-6090-40b2-9f37-2a4de88f3063;;WD)(OA;CIIO;WP;3f78c3e5-f79a-46bd-a0b8-9d18116ddc79;bf967a86-0de6-11d0-a285-00aa003049e2;PS)(A;;RPWPCRCCDCLCLORCWOWDSDDTSW;;;BA)",
	"O:BAD:P(A;;GA;;;SY)(A;OICI;GR;;;AU)(D;;WD;;;WD)",
	"D:NO_ACCESS_CONTROL",
	"O:SYD:(A;;0x800110;;;AU)S:(OU;CISAFA;WP;f30e3bbe-9ff0-11d1-b603-0000f80367c1;;WD)",
}

func windowsBytes(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) []byte {
	t.Helper()
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length()))
}

func TestWindowsOracle(t *testing.T) {
	for _, sddl := range windowsSDDLCases {
		winSD, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("%s : SDDL refusé par Windows : %v", sddl, err)
		}
		raw := windowsBytes(t, winSD)
		winText := winSD.String()

		sd, err := ParseSecurityDescriptor(raw)
		if err != nil {
			t.Errorf("%s : %v", sddl, err)
			continue
		}
		out, err := sd.Marshal()
		if err != nil {
			t.Errorf("%s : Marshal : %v", sddl, err)
			continue
		}
		if !bytes.Equal(out, raw) {
			t.Errorf("%s : réencodage différent\n win %x\n go  %x", sddl, raw, out)
		}

		// Windows relit notre encodage. Le tampon est aligné sur 8 octets.
		buf := make([]uint64, (len(out)+7)/8)
		copy(unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(out)), out)
		back := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&buf[0]))
		if got := back.String(); got != winText {
			t.Errorf("%s : Windows relit %q au lieu de %q", sddl, got, winText)
		}

		if got := sd.String(); got != winText {
			t.Errorf("rendu SDDL\n go  %s\n win %s", got, winText)
		}
	}
}
