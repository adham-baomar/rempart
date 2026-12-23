// internal/collector/sysvol/content_test.go
//
// Contenu des GPO : déchiffrement d'un cpassword (vecteur publié), relevé des
// éléments de préférence par type, encodages UTF-16, limites et erreurs.
package sysvol

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf16"

	"github.com/adham-baomar/rempart/internal/model"
)

// encryptGPP chiffre comme la console GPMC d'avant MS14-025.
func encryptGPP(t *testing.T, plain string) string {
	t.Helper()
	u := utf16.Encode([]rune(plain))
	pt := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(pt[2*i:], c)
	}
	n := aes.BlockSize - len(pt)%aes.BlockSize
	for range n {
		pt = append(pt, byte(n))
	}
	block, err := aes.NewCipher(gppKey)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(pt))
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(ct, pt)
	return strings.TrimRight(base64.StdEncoding.EncodeToString(ct), "=")
}

func TestDecryptGPP(t *testing.T) {
	// Vecteur largement publié (Get-GPPPassword, gpp-decrypt).
	got, err := decryptGPP("j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw")
	if err != nil || got != "Local*P4ssword!" {
		t.Fatalf("vecteur publié : %q, %v", got, err)
	}
	for _, p := range []string{"a", "Passw0rd-été", strings.Repeat("x", 40)} {
		got, err := decryptGPP(encryptGPP(t, p))
		if err != nil || got != p {
			t.Errorf("aller-retour %q : %q, %v", p, got, err)
		}
	}
	for _, bad := range []string{"", "!!!", "QUJD", base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if decryptable(bad) {
			t.Errorf("%q ne devrait pas se déchiffrer", bad)
		}
	}
}

const groupsXML = `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)" image="2" changed="2019-03-04 10:11:12" uid="{1}">
    <Properties action="U" newName="" fullName="" description="" cpassword="%s" changeLogon="0" noChange="1" neverExpires="1" acctDisabled="0" subAuthority="RID_ADMIN" userName="Administrator (built-in)"/>
  </User>
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="svc-nopw" changed="2019-03-04 10:11:12" uid="{2}">
    <Properties action="U" cpassword="" userName="svc-nopw"/>
  </User>
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" uid="{3}">
    <Properties action="U" groupName="Administrators (built-in)"/>
  </Group>
</Groups>`

const tasksXML = `<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}">
  <TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}" name="Backup" changed="2020-01-02 03:04:05" disabled="1" uid="{4}">
    <Properties action="C" name="Backup" runAs="CORP\svc-backup" logonType="Password" cpassword="%s"/>
  </TaskV2>
</ScheduledTasks>`

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := []byte{0xFF, 0xFE}
	for _, c := range u {
		b = binary.LittleEndian.AppendUint16(b, c)
	}
	return b
}

func TestParseGPP(t *testing.T) {
	data := []byte(strings.Replace(groupsXML, "%s", encryptGPP(t, "S3cret!"), 1))
	pw, err := parseGPP(append([]byte{0xEF, 0xBB, 0xBF}, data...), "Machine/Preferences/Groups/Groups.xml", "machine")
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 1 {
		t.Fatalf("%d mot(s) de passe, 1 attendu : %+v", len(pw), pw)
	}
	want := model.GPPPassword{File: "Machine/Preferences/Groups/Groups.xml", Part: "machine", Kind: "Groups", Element: "User",
		Item: "Administrator (built-in)", UserName: "Administrator (built-in)", Action: "U", Changed: "2019-03-04 10:11:12", Decryptable: true}
	if pw[0] != want {
		t.Errorf("relevé %+v\nattendu %+v", pw[0], want)
	}

	// Tâche planifiée, fichier en UTF-16 avec déclaration utf-16, élément désactivé.
	x := strings.Replace(strings.Replace(tasksXML, "%s", encryptGPP(t, "x"), 1), "utf-8", "utf-16", 1)
	pw, err = parseGPP(utf16LE(x), "User/Preferences/ScheduledTasks/ScheduledTasks.xml", "user")
	if err != nil || len(pw) != 1 {
		t.Fatalf("tâche : %+v, %v", pw, err)
	}
	if p := pw[0]; p.Kind != "ScheduledTasks" || p.Element != "TaskV2" || p.UserName != `CORP\svc-backup` || !p.Disabled || !p.Decryptable || p.Action != "C" {
		t.Errorf("tâche : %+v", p)
	}

	// Valeur corrompue : signalée, non déchiffrable.
	pw, _ = parseGPP([]byte(strings.Replace(groupsXML, "%s", "ZZZZ", 1)), "f.xml", "machine")
	if len(pw) != 1 || pw[0].Decryptable {
		t.Errorf("valeur corrompue : %+v", pw)
	}
	// Aucun cpassword : rien, sans analyse XML.
	if pw, err := parseGPP([]byte("<Drives><Drive/></Drives>"), "f.xml", "user"); pw != nil || err != nil {
		t.Errorf("sans cpassword : %+v, %v", pw, err)
	}
	// XML cassé : erreur, relevés antérieurs conservés.
	broken := strings.Replace(groupsXML, "%s", encryptGPP(t, "y"), 1)
	broken = broken[:strings.Index(broken, "<Group ")] + "<oops"
	if pw, err := parseGPP([]byte(broken), "f.xml", "machine"); err == nil || len(pw) != 1 {
		t.Errorf("XML cassé : %+v, %v", pw, err)
	}
}

func TestDecodeText(t *testing.T) {
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"utf8":       {[]byte("é"), "é"},
		"bom utf8":   {[]byte("\xEF\xBB\xBFé"), "é"},
		"utf16le":    {utf16LE("[Unicode]"), "[Unicode]"},
		"utf16 nbom": {utf16LE("[Unicode]")[2:], "[Unicode]"},
		"utf16be":    {[]byte{0xFE, 0xFF, 0, 'a', 0, 'b'}, "ab"},
		"latin1":     {[]byte{'c', 'a', 'f', 0xE9}, "café"},
	} {
		if got := decodeText(tc.in); got != tc.want {
			t.Errorf("%s : %q, attendu %q", name, got, tc.want)
		}
	}
}

func TestCollectContent(t *testing.T) {
	const dc = "dc01.corp.local"
	const unc1 = `\\dc01.corp.local\SysVol\corp.local\Policies\{G1}`
	big := make([]byte, MaxFileSize+1)
	r := &fakeReader{trees: map[string]fstest.MapFS{
		unc1: {
			"GPT.INI":                               {Data: []byte("[General]\r\nVersion=3\r\n")},
			"Machine/Preferences/Groups/Groups.xml": {Data: []byte(strings.Replace(groupsXML, "%s", encryptGPP(t, "a"), 1))},
			"User/Preferences/ScheduledTasks/ScheduledTasks.xml": {Data: []byte(strings.Replace(tasksXML, "%s", encryptGPP(t, "b"), 1))},
			"machine/preferences/Drives/Drives.xml":              {Data: []byte(`<Drives><Drive name="H:"><Properties path="\\srv\h" username="u" cpassword=""/></Drive></Drives>`)},
			"Machine/Preferences/Huge/Huge.xml":                  {Data: big},
			"Machine/Scripts/Startup/run.xml":                    {Data: []byte(`<x cpassword="abc"/>`)}, // hors préférences
		},
	}}
	gpos := []model.GPO{
		{Object: model.Object{Name: "{G1}"}, DisplayName: "Postes", FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{G1}`},
		{Object: model.Object{Name: "{G2}"}, DisplayName: "Absente", FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{G2}`},
		{Object: model.Object{Name: "{G3}"}, DisplayName: "Sans chemin"},
	}
	ok, warns, err := CollectContent(context.Background(), r, dc, gpos)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	c := gpos[0].Content
	if c == nil || c.Files != 3 || !c.Truncated || c.Error != "" {
		t.Fatalf("contenu G1 : %+v", c)
	}
	if len(c.Passwords) != 2 || c.Passwords[0].Kind != "Groups" || c.Passwords[1].Part != "user" {
		t.Errorf("mots de passe G1 : %+v", c.Passwords)
	}
	if g2 := gpos[1].Content; g2 == nil || g2.Error == "" {
		t.Errorf("G2 illisible attendu : %+v", g2)
	}
	if gpos[2].Content != nil {
		t.Errorf("G3 sans chemin : %+v", gpos[2].Content)
	}
	if len(warns) != 2 || !strings.Contains(warns[0], "Postes") || !strings.Contains(warns[1], "Absente") {
		t.Errorf("avertissements : %q", warns)
	}

	// Aucune GPO lisible : erreur ; pas de lecteur : non pris en charge.
	gpos = []model.GPO{{Object: model.Object{Name: "{G2}"}, FileSysPath: `\\corp.local\SysVol\corp.local\Policies\{G2}`}}
	if ok, _, err := CollectContent(context.Background(), r, dc, gpos); ok || err == nil {
		t.Errorf("aucune GPO lisible : ok=%v err=%v", ok, err)
	}
	if _, _, err := CollectContent(context.Background(), nil, dc, gpos); err != ErrUnsupported {
		t.Errorf("sans lecteur : %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := CollectContent(ctx, r, dc, gpos); err == nil {
		t.Error("contexte annulé : erreur attendue")
	}
}

const gptTmpl = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\n" +
	"[Privilege Rights]\r\n; commentaire\r\nSeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1105\r\n" +
	"SeServiceLogonRight = CORP\\svc-app, \"*S-1-5-80-0\"\r\nSeTcbPrivilege =\r\nmal formé\r\n" +
	"[Version]\r\nsignature=\"$CHICAGO$\"\r\n"

func TestParsePrivilegeRights(t *testing.T) {
	got := parsePrivilegeRights(decodeText(utf16LE(gptTmpl)))
	if len(got) != 3 {
		t.Fatalf("%d droits : %+v", len(got), got)
	}
	if got[0].Right != "SeDebugPrivilege" || len(got[0].Trustees) != 2 || got[0].Trustees[1] != "*S-1-5-21-1-2-3-1105" {
		t.Errorf("SeDebug : %+v", got[0])
	}
	if got[1].Trustees[0] != `CORP\svc-app` || got[1].Trustees[1] != "*S-1-5-80-0" {
		t.Errorf("SeServiceLogonRight : %+v", got[1])
	}
	if got[2].Right != "SeTcbPrivilege" || got[2].Trustees == nil || len(got[2].Trustees) != 0 {
		t.Errorf("SeTcb vide : %+v", got[2])
	}
	c, err := readContent(context.Background(), fstest.MapFS{
		"Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": {Data: utf16LE(gptTmpl)},
		"User/Microsoft/Windows NT/SecEdit/GptTmpl.inf":    {Data: utf16LE(gptTmpl)}, // ignoré
	})
	if err != nil || !c.SecurityTemplate || len(c.UserRights) != 3 || c.Files != 1 {
		t.Errorf("modèle de sécurité : %+v, %v", c, err)
	}
}
