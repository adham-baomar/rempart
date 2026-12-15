// internal/winsec/descriptor_test.go
package winsec

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// handSD est un descripteur auto-relatif écrit octet par octet à partir de
// [MS-DTYP], sans passer par le code testé. SDDL attendu :
//
//	O:BAG:SYD:PAI(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)(OA;CIID;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;BA)
const handSD = "" +
	// en-tête : révision 1, Sbz1 0, Control 0x9404 (SR|PD|DI|DP),
	// propriétaire en 0x14, groupe en 0x24, pas de SACL, DACL en 0x30
	"01000494" + "14000000" + "24000000" + "00000000" + "30000000" +
	// propriétaire S-1-5-32-544
	"0102000000000005" + "20000000" + "20020000" +
	// groupe S-1-5-18
	"0101000000000005" + "12000000" +
	// DACL : révision 4, taille 0x48, 2 ACE
	"04004800" + "02000000" +
	// ACE 1 : ACCESS_ALLOWED, CI, taille 0x14, masque 0x000F01FF, S-1-5-11
	"00021400" + "ff010f00" + "0101000000000005" + "0b000000" +
	// ACE 2 : ACCESS_ALLOWED_OBJECT, CI|ID, taille 0x2C, masque CR, ObjectType présent,
	// DS-Replication-Get-Changes-All, S-1-5-32-544
	"05122c00" + "00010000" + "01000000" + "adf6311107 9cd111f79f00c04fc2dcd2" +
	"0102000000000005" + "20000000" + "20020000"

const handSDDL = "O:BAG:SYD:PAI(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AU)" +
	"(OA;CIID;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;BA)"

var (
	sidBA = MustParseSIDString("S-1-5-32-544")
	sidSY = MustParseSIDString("S-1-5-18")
	sidAU = MustParseSIDString("S-1-5-11")
	sidWD = MustParseSIDString("S-1-1-0")
	sidX  = MustParseSIDString("S-1-5-21-1-2-3-1105")
)

func handBytes(t *testing.T) []byte {
	t.Helper()
	return mustHex(t, strings.ReplaceAll(handSD, " ", ""))
}

// mustHexF décode un vecteur pour le corpus du fuzzing.
func mustHexF(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func holdsOnly(sids ...SID) func(SID) bool {
	return func(s SID) bool {
		for _, x := range sids {
			if x.Equal(s) {
				return true
			}
		}
		return false
	}
}

func TestParseHandVector(t *testing.T) {
	raw := handBytes(t)
	if len(raw) != 120 {
		t.Fatalf("vecteur de %d octets, 120 attendus", len(raw))
	}
	sd, err := ParseSecurityDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !sd.Owner.Equal(sidBA) || !sd.Group.Equal(sidSY) || sd.SACL != nil {
		t.Fatalf("en-tête mal décodé : %+v", sd)
	}
	if !sd.IsDACLProtected() || sd.HasUnprotectiveDACL() {
		t.Fatal("drapeaux DACL mal décodés")
	}
	if sd.DACL.Revision != ACLRevisionDS || len(sd.DACL.ACEs) != 2 {
		t.Fatalf("DACL : %+v", sd.DACL)
	}
	a1, a2 := sd.DACL.ACEs[0], sd.DACL.ACEs[1]
	if a1.Type != ACETypeAccessAllowed || a1.Mask != DSGenericAll || !a1.SID.Equal(sidAU) {
		t.Fatalf("ACE 1 : %+v", a1)
	}
	if a2.Type != ACETypeAccessAllowedObject || !a2.IsInherited() || !a2.HasObjectType() ||
		a2.HasInheritedObjectType() || a2.ObjectType != RightDSReplicationGetChangesAll {
		t.Fatalf("ACE 2 : %+v", a2)
	}
	if got := sd.String(); got != handSDDL {
		t.Fatalf("SDDL\n got %s\nwant %s", got, handSDDL)
	}
	out, err := sd.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, raw) {
		t.Fatalf("aller-retour différent\n got %x\nwant %x", out, raw)
	}
}

func TestEvaluateHandVector(t *testing.T) {
	sd, err := ParseSecurityDescriptor(handBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	var none GUID
	cases := []struct {
		name  string
		want  AccessMask
		obj   GUID
		holds func(SID) bool
		ok    bool
	}{
		{"AU contrôle total", RightWriteDACL | RightWriteOwner, none, holdsOnly(sidAU), true},
		{"AU droit générique", RightGenericAll, none, holdsOnly(sidAU), true},
		{"BA DCSync All par ACE objet", RightDSControlAccess, RightDSReplicationGetChangesAll, holdsOnly(sidX, sidBA), true},
		// BA est propriétaire mais n'a que ReadControl et WriteDacl implicites.
		{"BA autre droit étendu", RightDSControlAccess, RightDSReplicationGetChanges, holdsOnly(sidBA), false},
		{"Everyone rien", RightDSReadProperty, none, holdsOnly(sidWD), false},
	}
	for _, c := range cases {
		got, _ := sd.Evaluate(c.want, c.obj, c.holds)
		if got != c.ok {
			t.Errorf("%s : obtenu %v, attendu %v", c.name, got, c.ok)
		}
	}
	// Droits implicites du propriétaire.
	if ok, _ := sd.Evaluate(RightWriteDACL|RightReadControl, none, holdsOnly(sidBA)); !ok {
		t.Error("le propriétaire doit avoir WriteDacl implicitement")
	}
	if ok, _ := sd.Evaluate(RightWriteOwner, none, holdsOnly(sidBA)); ok {
		t.Error("WriteOwner n'est pas implicite pour le propriétaire")
	}
}

func TestOwnerRightsRemovesImplicit(t *testing.T) {
	owner := sidX
	sd := &SecurityDescriptor{
		Control: SEDACLPresent,
		Owner:   &owner,
		DACL: &ACL{ACEs: []ACE{
			{Type: ACETypeAccessAllowed, Mask: RightReadControl, SID: OwnerRightsSID},
		}},
	}
	if ok, _ := sd.Evaluate(RightReadControl, GUID{}, holdsOnly(owner)); !ok {
		t.Error("OWNER RIGHTS doit s'appliquer au propriétaire")
	}
	if ok, _ := sd.Evaluate(RightWriteDACL, GUID{}, holdsOnly(owner)); ok {
		t.Error("une ACE OWNER RIGHTS supprime le WriteDacl implicite")
	}
}

func TestEvaluateOrderAndFlags(t *testing.T) {
	deny := ACE{Type: ACETypeAccessDenied, Mask: RightDSWriteProperty, SID: sidX}
	allow := ACE{Type: ACETypeAccessAllowed, Mask: RightGenericAll, SID: sidX}
	h := holdsOnly(sidX)

	l := &ACL{ACEs: []ACE{deny, allow}}
	if ok, d := l.Evaluate(RightDSWriteProperty, GUID{}, h); ok || d != RightDSWriteProperty {
		t.Errorf("refus en tête : ok=%v denied=%v", ok, d)
	}
	l = &ACL{ACEs: []ACE{allow, deny}}
	if ok, _ := l.Evaluate(RightDSWriteProperty, GUID{}, h); !ok {
		t.Error("une autorisation placée avant le refus doit l'emporter")
	}

	io := allow
	io.Flags = ACEFlagContainerInherit | ACEFlagInheritOnly
	l = &ACL{ACEs: []ACE{io}}
	if ok, _ := l.Evaluate(RightDSReadProperty, GUID{}, h); ok {
		t.Error("une ACE INHERIT_ONLY ne s'applique pas à l'objet")
	}

	// Droits cumulés sur deux ACE.
	l = &ACL{ACEs: []ACE{
		{Type: ACETypeAccessAllowed, Mask: RightWriteDACL, SID: sidX},
		{Type: ACETypeAccessAllowed, Mask: RightWriteOwner, SID: sidAU},
	}}
	if ok, _ := l.Evaluate(RightWriteDACL|RightWriteOwner, GUID{}, holdsOnly(sidX, sidAU)); !ok {
		t.Error("les droits de deux ACE doivent se cumuler")
	}

	// Refus objet ciblé : il ne touche que son GUID.
	l = &ACL{ACEs: []ACE{
		{Type: ACETypeAccessDeniedObject, Mask: RightDSWriteProperty, ObjectFlags: ACEObjectTypePresent,
			ObjectType: AttrKeyCredentialLink, SID: sidX},
		allow,
	}}
	if ok, _ := l.Evaluate(RightDSWriteProperty, AttrKeyCredentialLink, h); ok {
		t.Error("le refus objet doit bloquer msDS-KeyCredentialLink")
	}
	if ok, _ := l.Evaluate(RightDSWriteProperty, AttrGPLink, h); !ok {
		t.Error("le refus objet ne doit pas bloquer un autre attribut")
	}
}

func TestEvaluateTypesPropertySet(t *testing.T) {
	personalInfo := MustParseGUID("77b5b886-944a-11d1-aebd-0000f80367c1") // Personal-Information
	attr := MustParseGUID("bf967a49-0de6-11d0-a285-00aa003049e2")         // telephoneNumber
	l := &ACL{ACEs: []ACE{
		{Type: ACETypeAccessAllowedObject, Mask: RightDSWriteProperty, ObjectFlags: ACEObjectTypePresent,
			ObjectType: personalInfo, SID: sidX},
	}}
	h := holdsOnly(sidX)
	if ok, _ := l.Evaluate(RightDSWriteProperty, attr, h); ok {
		t.Error("sans le jeu de propriétés, l'attribut seul n'est pas couvert")
	}
	if ok, _ := l.EvaluateTypes(RightDSWriteProperty, []GUID{attr, personalInfo}, h); !ok {
		t.Error("l'ACE sur le jeu de propriétés doit couvrir son attribut")
	}
	l.ACEs = append([]ACE{{Type: ACETypeAccessDeniedObject, Mask: RightDSWriteProperty,
		ObjectFlags: ACEObjectTypePresent, ObjectType: personalInfo, SID: sidX}}, l.ACEs...)
	if ok, d := l.EvaluateTypes(RightDSWriteProperty, []GUID{attr, personalInfo}, h); ok || d == 0 {
		t.Error("un refus sur le jeu de propriétés doit bloquer l'attribut")
	}
}

func TestACEGrants(t *testing.T) {
	enroll := ACE{
		Type: ACETypeAccessAllowedObject, Mask: RightDSControlAccess,
		ObjectFlags: ACEObjectTypePresent, ObjectType: RightCertificateEnrollment, SID: sidAU,
	}
	if !enroll.Grants(RightDSControlAccess, RightCertificateEnrollment) {
		t.Error("Enroll attendu")
	}
	if enroll.Grants(RightDSControlAccess, RightCertificateAutoEnrollment) {
		t.Error("AutoEnroll non accordé")
	}
	if enroll.Grants(RightDSControlAccess, GUID{}) {
		t.Error("une ACE objet n'accorde pas le droit sur l'objet entier")
	}
	all := ACE{Type: ACETypeAccessAllowed, Mask: RightDSControlAccess, SID: sidAU}
	if !all.Grants(RightDSControlAccess, RightCertificateEnrollment) {
		t.Error("All-Extended-Rights couvre Enroll")
	}
	cb := all
	cb.Type = ACETypeAccessAllowedCallback
	cb.ApplicationData = []byte("artx\x00\x00\x00\x00")
	if cb.Grants(RightDSControlAccess, GUID{}) {
		t.Error("une ACE conditionnelle ne doit pas être comptée")
	}
	deny := all
	deny.Type = ACETypeAccessDenied
	if deny.Grants(RightDSControlAccess, GUID{}) {
		t.Error("un refus n'accorde rien")
	}
}

func TestNullAndAbsentDACL(t *testing.T) {
	// Control = SR|DP, aucun offset : DACL NULL.
	raw := mustHex(t, "01000480"+strings.Repeat("00000000", 4))
	sd, err := ParseSecurityDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !sd.HasNullDACL() || !sd.HasUnprotectiveDACL() {
		t.Fatal("DACL NULL non détectée")
	}
	if got := sd.String(); got != "D:NO_ACCESS_CONTROL" {
		t.Fatalf("SDDL %q", got)
	}
	if ok, _ := sd.Evaluate(RightGenericAll, GUID{}, holdsOnly(sidWD)); !ok {
		t.Error("une DACL NULL accorde tout")
	}
	out, err := sd.Marshal()
	if err != nil || !bytes.Equal(out, raw) {
		t.Fatalf("aller-retour : %x, %v", out, err)
	}

	// Control = SR seul : pas de DACL du tout.
	sd, err = ParseSecurityDescriptor(mustHex(t, "01000080"+strings.Repeat("00000000", 4)))
	if err != nil {
		t.Fatal(err)
	}
	if sd.HasNullDACL() || !sd.HasUnprotectiveDACL() {
		t.Fatal("DACL absente mal classée")
	}
}

func TestUnknownAndCallbackACERoundTrip(t *testing.T) {
	owner := sidBA
	sd := &SecurityDescriptor{
		Control: SEDACLPresent | SESACLPresent | SEDACLAutoInherited,
		Owner:   &owner,
		SACL: &ACL{ACEs: []ACE{
			{Type: ACETypeSystemAuditObject, Flags: ACEFlagContainerInherit | ACEFlagSuccessfulAccess | ACEFlagFailedAccess,
				Mask: RightDSWriteProperty, ObjectFlags: ACEObjectTypePresent | ACEInheritedObjectTypePresent,
				ObjectType: AttrKeyCredentialLink, InheritedObjectType: ClassComputer, SID: sidWD},
		}},
		DACL: &ACL{ACEs: []ACE{
			{Type: ACETypeAccessAllowedCallback, Mask: RightDSReadProperty, SID: sidAU,
				ApplicationData: []byte{'a', 'r', 't', 'x', 0x00, 0x00, 0x00, 0x00}},
			{Type: ACEType(0x14), Flags: 0, Raw: mustHex(t, "1400080001020304")},
			{Type: ACETypeAccessAllowed, Mask: RightDSList, SID: sidAU},
		}},
	}
	raw, err := sd.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseSecurityDescriptor(raw)
	if err != nil {
		t.Fatal(err)
	}
	// Marshal pose SE_SELF_RELATIVE ; ACL.Revision 0 devient 2 ou 4.
	sd.Control |= SESelfRelative
	sd.SACL.Revision, sd.DACL.Revision = ACLRevisionDS, ACLRevision
	sd.Revision = 1
	if !back.Equal(sd) {
		t.Fatalf("aller-retour\n got %s\nwant %s", back, sd)
	}
	raw2, _ := back.Marshal()
	if !bytes.Equal(raw, raw2) {
		t.Fatal("second encodage différent")
	}
	want := "O:BAD:AI(XA;;RP;;;AU;<condition 8 octets>)(0x14;8 octets non décodés)(A;;LC;;;AU)" +
		"S:(OU;CISAFA;WP;5b47d60f-6090-40b2-9f37-2a4de88f3063;bf967a86-0de6-11d0-a285-00aa003049e2;WD)"
	if got := back.String(); got != want {
		t.Fatalf("SDDL\n got %s\nwant %s", got, want)
	}
}

func TestSDDLDomainAliases(t *testing.T) {
	dom := MustParseSIDString("S-1-5-21-1-2-3")
	da, ea, user := dom.WithRID(512), dom.WithRID(519), dom.WithRID(1105)
	sd := &SecurityDescriptor{
		Owner: &da,
		DACL: &ACL{ACEs: []ACE{
			{Type: ACETypeAccessAllowed, Mask: DSGenericAll, SID: ea},
			{Type: ACETypeAccessAllowed, Mask: 0x00000110 | 0x00800000, SID: user},
		}},
	}
	want := "O:DAD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;EA)(A;;0x800110;;;S-1-5-21-1-2-3-1105)"
	if got := sd.SDDLDomain(dom); got != want {
		t.Fatalf("SDDL\n got %s\nwant %s", got, want)
	}
	if got := sd.String(); !strings.HasPrefix(got, "O:S-1-5-21-1-2-3-512D:") {
		t.Fatalf("sans domaine, pas d'alias : %s", got)
	}
}

func TestAccessMask(t *testing.T) {
	if RightGenericAll.Normalize() != DSGenericAll || DSGenericAll != 0x000F01FF {
		t.Fatalf("GenericAll → %v", RightGenericAll.Normalize())
	}
	if !RightGenericWrite.Has(RightDSWriteProperty | RightDSSelf) {
		t.Error("GenericWrite couvre WriteProperty et Self")
	}
	if RightGenericWrite.Has(RightWriteDACL) {
		t.Error("GenericWrite ne couvre pas WriteDacl")
	}
	if got := DSGenericAll.String(); got != "0x000F01FF (FullControl)" {
		t.Errorf("String : %s", got)
	}
	if got := (RightWriteDACL | 0x00800000).String(); got != "0x00840000 (WriteDacl|0x00800000)" {
		t.Errorf("String : %s", got)
	}
	if got := SDDLMask(0x001F01FF); got != "FA" {
		t.Errorf("FA : %s", got)
	}
	if GUIDName(RightDSReplicationGetChangesAll) != "DS-Replication-Get-Changes-All" {
		t.Error("nom du droit DCSync")
	}
}

func TestParseErrors(t *testing.T) {
	good := handBytes(t)
	mut := func(f func(b []byte) []byte) []byte {
		return f(append([]byte(nil), good...))
	}
	cases := map[string][]byte{
		"vide":             nil,
		"révision":         mut(func(b []byte) []byte { b[0] = 2; return b }),
		"format absolu":    mut(func(b []byte) []byte { b[3] &^= 0x80; return b }),
		"offset hors":      mut(func(b []byte) []byte { b[4] = 0xF0; return b }),
		"tronqué":          good[:100],
		"AclSize":          mut(func(b []byte) []byte { b[0x32] = 0xFF; return b }),
		"AceCount":         mut(func(b []byte) []byte { b[0x34] = 0x40; return b }),
		"AceSize":          mut(func(b []byte) []byte { b[0x3a] = 0xF0; return b }),
		"révision ACL":     mut(func(b []byte) []byte { b[0x30] = 3; return b }),
		"SID d'ACE":        mut(func(b []byte) []byte { b[0x3c+4] = 9; return b }),
		"ObjectType court": mut(func(b []byte) []byte { b[0x4e] = 0x14; return b }),
	}
	for name, raw := range cases {
		if _, err := ParseSecurityDescriptor(raw); !errors.Is(err, ErrInvalidDescriptor) {
			t.Errorf("%s : erreur %v", name, err)
		}
	}
}

// FuzzParseSecurityDescriptor vérifie qu'aucune entrée ne provoque de panique et
// que tout descripteur accepté se réencode de façon stable.
func FuzzParseSecurityDescriptor(f *testing.F) {
	f.Add(mustHexF(handSD))
	f.Add(mustHexF("01000480" + strings.Repeat("00000000", 4)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		sd, err := ParseSecurityDescriptor(raw)
		if err != nil {
			return
		}
		_ = sd.String()
		out, err := sd.Marshal()
		if err != nil {
			return // ACL trop grande une fois les composants séparés, par exemple
		}
		back, err := ParseSecurityDescriptor(out)
		if err != nil {
			t.Fatalf("réencodage illisible : %v\nentrée %x\nsortie %x", err, raw, out)
		}
		if !back.Equal(sd) {
			t.Fatalf("réencodage différent\nentrée %x\nsortie %x", raw, out)
		}
		out2, err := back.Marshal()
		if err != nil || !bytes.Equal(out, out2) {
			t.Fatalf("encodage instable : %v", err)
		}
	})
}
