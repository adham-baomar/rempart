// internal/collector/sysvol/regpol_test.go
package sysvol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf16"

	"github.com/adham-baomar/rempart/internal/model"
)

// polEntry encode une entrée [clé;nom;type;taille;données] de Registry.pol.
func polEntry(key, name string, typ uint32, data []byte) []byte {
	var b bytes.Buffer
	ch := func(c rune) { _ = binary.Write(&b, binary.LittleEndian, uint16(c)) }
	str := func(s string) {
		for _, u := range utf16.Encode([]rune(s)) {
			_ = binary.Write(&b, binary.LittleEndian, u)
		}
		ch(0)
	}
	ch('[')
	str(key)
	ch(';')
	str(name)
	ch(';')
	_ = binary.Write(&b, binary.LittleEndian, typ)
	ch(';')
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(data)))
	ch(';')
	b.Write(data)
	ch(']')
	return b.Bytes()
}

func dwordData(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func szData(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func polFile(entries ...[]byte) []byte {
	out := append([]byte("PReg"), 1, 0, 0, 0)
	for _, e := range entries {
		out = append(out, e...)
	}
	return out
}

func TestParseRegistryPol(t *testing.T) {
	const lsa = `SYSTEM\CurrentControlSet\Control\Lsa`
	data := polFile(
		polEntry(lsa, "LmCompatibilityLevel", regDWORD, dwordData(5)),
		polEntry(lsa+`\MSV1_0`, "NTLMMinClientSec", regDWORD, dwordData(537395200)),
		polEntry(lsa, "**soft.NoLMHash", regDWORD, dwordData(1)),
		polEntry(lsa, "**del.RunAsPPL", regSZ, szData(" ")),
		polEntry(`Software\Policies\Microsoft\Edge`, "HomepageLocation", regSZ, szData("https://x")), // non suivie
		polEntry(`SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\`, "AuditNTLMInDomain", regDWORD, dwordData(7)),
		polEntry(lsa, "Notes", regExpandSZ, szData("%SystemRoot%")),
		polEntry(lsa, "Big", regQWORD, binary.LittleEndian.AppendUint64(nil, 1<<40)),
		polEntry(lsa, "Bin", 3, []byte{1, 2, 3}), // binaire : ignoré
	)
	got, err := parseRegistryPol(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.RegistryValue{
		{Key: lsa + `\LmCompatibilityLevel`, Type: 4, Value: "5"},
		{Key: lsa + `\MSV1_0\NTLMMinClientSec`, Type: 4, Value: "537395200"},
		{Key: lsa + `\NoLMHash`, Type: 4, Value: "1"},
		{Key: `SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\AuditNTLMInDomain`, Type: 4, Value: "7"},
		{Key: lsa + `\Notes`, Type: 1, Value: "%SystemRoot%"},
		{Key: lsa + `\Big`, Type: 11, Value: "1099511627776"},
	}
	if len(got) != len(want) {
		t.Fatalf("%d valeurs : %+v", len(got), got)
	}
	for i := range want {
		want[i].Source = model.RegistrySourcePol
		if got[i] != want[i] {
			t.Errorf("valeur %d : %+v, attendu %+v", i, got[i], want[i])
		}
	}

	for name, bad := range map[string][]byte{
		"signature": []byte("XXXX\x01\x00\x00\x00"),
		"version":   []byte("PReg\x02\x00\x00\x00"),
		"tronqué":   polFile(polEntry(lsa, "LmCompatibilityLevel", regDWORD, dwordData(5)))[:30],
		"taille":    polFile(polEntry(lsa, "X", regDWORD, dwordData(5)))[:len(polFile(polEntry(lsa, "X", regDWORD, dwordData(5))))-4],
	} {
		if _, err := parseRegistryPol(bad); !errors.Is(err, errPReg) {
			t.Errorf("%s : erreur attendue, obtenu %v", name, err)
		}
	}
	// Entrée valide suivie de déchets : la valeur lue est gardée.
	partial := append(polFile(polEntry(lsa, "LmCompatibilityLevel", regDWORD, dwordData(3))), 'x', 0)
	if vals, err := parseRegistryPol(partial); err == nil || len(vals) != 1 {
		t.Errorf("fichier partiellement valide : %v %+v", err, vals)
	}
}

func TestReadContentRegistryPol(t *testing.T) {
	const lsa = `SYSTEM\CurrentControlSet\Control\Lsa`
	fsys := fstest.MapFS{
		"Machine/Registry.pol": {Data: polFile(polEntry(lsa, "LmCompatibilityLevel", regDWORD, dwordData(1)))},
		"Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": {Data: []byte("[Registry Values]\r\n" +
			`MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5` + "\r\n")},
		"User/Registry.pol": {Data: []byte("pas lu")},
	}
	c, err := readContent(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	if !c.PolicyFile || !c.SecurityTemplate || len(c.RegistryValues) != 2 || c.Error != "" {
		t.Fatalf("%+v", c)
	}
	// Le modèle de sécurité (appliqué après les modèles d'administration) est en tête.
	if c.RegistryValues[0].Source != "" || c.RegistryValues[0].Value != "5" || c.RegistryValues[1].Source != model.RegistrySourcePol {
		t.Errorf("ordre : %+v", c.RegistryValues)
	}
	fsys["Machine/Registry.pol"] = &fstest.MapFile{Data: []byte("corrompu")}
	c, _ = readContent(context.Background(), fsys)
	if c.Error == "" || len(c.RegistryValues) != 1 {
		t.Errorf("Registry.pol illisible : %+v", c)
	}
}

func TestParseGPPRegistry(t *testing.T) {
	xmlText := `<?xml version="1.0" encoding="utf-8"?>
<RegistrySettings clsid="{A3CCFC41-DFDB-43a5-8D26-0FE8B954DA51}">
  <Registry clsid="{9CD4B2F4-923D-47f5-A062-E897DD1DAD50}" name="RunAsPPL">
    <Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SYSTEM\CurrentControlSet\Control\Lsa" name="RunAsPPL" type="REG_DWORD" value="00000002"/>
  </Registry>
  <Registry name="désactivé" disabled="1">
    <Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SYSTEM\CurrentControlSet\Control\Lsa" name="NoLMHash" type="REG_DWORD" value="00000000"/>
  </Registry>
  <Registry name="suppression">
    <Properties action="D" hive="HKEY_LOCAL_MACHINE" key="SYSTEM\CurrentControlSet\Control\Lsa" name="LmCompatibilityLevel" type="REG_DWORD" value="00000001"/>
  </Registry>
  <Registry name="utilisateur">
    <Properties action="U" hive="HKEY_CURRENT_USER" key="SYSTEM\CurrentControlSet\Control\Lsa" name="X" type="REG_DWORD" value="00000001"/>
  </Registry>
  <Collection name="Credential Guard">
    <Registry name="cg">
      <Properties action="C" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" name="LsaCfgFlags" type="REG_DWORD" value="00000001"/>
    </Registry>
    <Filters><FilterOs/></Filters>
  </Collection>
  <Registry name="autre">
    <Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Contoso" name="Y" type="REG_SZ" value="z"/>
  </Registry>
</RegistrySettings>`
	got, err := parseGPPRegistry([]byte(xmlText))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.RegistryValue{
		{Key: `SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL`, Type: 4, Value: "2", Source: model.RegistrySourceGPP},
		{Key: `SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\LsaCfgFlags`, Type: 4, Value: "1", Source: model.RegistrySourceGPP, Filtered: true},
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("%+v", got)
	}
	if _, err := parseGPPRegistry([]byte("<RegistrySettings><Registry>")); err == nil {
		t.Error("XML tronqué : erreur attendue")
	}
}

func TestReadContentRegistryOrder(t *testing.T) {
	const lsa = `SYSTEM\CurrentControlSet\Control\Lsa`
	gpp := `<RegistrySettings>
<Registry><Properties action="U" hive="HKEY_LOCAL_MACHINE" key="` + lsa + `" name="RunAsPPL" type="REG_DWORD" value="00000000"/></Registry>
<Registry><Properties action="U" hive="HKEY_LOCAL_MACHINE" key="` + lsa + `" name="RunAsPPL" type="REG_DWORD" value="00000001"/></Registry>
</RegistrySettings>`
	fsys := fstest.MapFS{
		"Machine/Registry.pol":                      {Data: polFile(polEntry(lsa, "RunAsPPL", regDWORD, dwordData(2)))},
		"Machine/Preferences/Registry/Registry.xml": {Data: []byte(gpp)},
		"Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": {Data: []byte("[Registry Values]\r\n" +
			`MACHINE\System\CurrentControlSet\Control\Lsa\RunAsPPL=4,0` + "\r\n")},
	}
	c, err := readContent(context.Background(), fsys)
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, v := range c.RegistryValues {
		order = append(order, v.Source+"="+v.Value)
	}
	// Préférences (dernier élément d'abord), modèle de sécurité, Registry.pol.
	if want := []string{"gpp=1", "gpp=0", "=0", "registry.pol=2"}; strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("ordre : %v", order)
	}
}
