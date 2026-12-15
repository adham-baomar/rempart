// internal/collector/sysvol/groups_test.go
//
// Groupes restreints ([Group Membership]) et groupes locaux des préférences
// (Groups.xml) : fusion des lignes, membres remplacés ou ajoutés, éléments
// désactivés ou ciblés, lecture par readContent.
package sysvol

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const gptTmplGroups = "[Unicode]\r\nUnicode=yes\r\n" +
	"[Group Membership]\r\n" +
	"*S-1-5-32-544__Memberof =\r\n" +
	"*S-1-5-32-544__Members = *S-1-5-21-1-2-3-512, CORP\\GG-ADM-T1,Administrator\r\n" +
	"CORP\\GG-RDP__Memberof = *S-1-5-32-555,\"*S-1-5-32-580\"\r\n" +
	"*S-1-5-32-551__Members =\r\n" +
	"sans-suffixe = x\r\n" +
	"__Members = y\r\n" +
	"; commentaire\r\n" +
	"cOrP\\gg-rdp__MEMBERS = alice\r\n" +
	"[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544\r\n" +
	"[Version]\r\nsignature=\"$CHICAGO$\"\r\n"

func TestParseGroupMembership(t *testing.T) {
	got := parseGroupMembership(decodeText(utf16LE(gptTmplGroups)))
	if len(got) != 3 {
		t.Fatalf("%d groupes : %+v", len(got), got)
	}
	adm := got[0]
	if adm.Group != "*S-1-5-32-544" || !adm.MembersSet || len(adm.MemberOf) != 0 ||
		!slices.Equal(adm.Members, []string{"*S-1-5-21-1-2-3-512", `CORP\GG-ADM-T1`, "Administrator"}) {
		t.Errorf("Administrateurs : %+v", adm)
	}
	rdp := got[1]
	if rdp.Group != `CORP\GG-RDP` || !slices.Equal(rdp.MemberOf, []string{"*S-1-5-32-555", "*S-1-5-32-580"}) ||
		!rdp.MembersSet || !slices.Equal(rdp.Members, []string{"alice"}) {
		t.Errorf("GG-RDP (lignes fusionnées sans tenir compte de la casse) : %+v", rdp)
	}
	if bo := got[2]; bo.Group != "*S-1-5-32-551" || !bo.MembersSet || len(bo.Members) != 0 {
		t.Errorf("Opérateurs de sauvegarde vidés : %+v", bo)
	}
	if parseGroupMembership("[Privilege Rights]\nSeDebugPrivilege = x\n") != nil {
		t.Error("sans section [Group Membership] : rien attendu")
	}
}

const localGroupsXML = `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="svc" uid="{1}">
    <Properties action="U" userName="svc"/>
  </User>
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" image="2" uid="{2}">
    <Properties action="U" newName="" description="" deleteAllUsers="1" deleteAllGroups="0" removeAccounts="0" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\GG-ADM-T1" action="ADD" sid="S-1-5-21-1-2-3-3503"/>
        <Member name="CORP\old" action="REMOVE" sid=""/>
      </Members>
    </Properties>
    <Filters><FilterOrgUnit not="0" bool="AND" name="OU=SERVERS,DC=corp,DC=local"/></Filters>
  </Group>
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Remote Desktop Users" disabled="1" uid="{3}">
    <Properties action="U" groupName="Remote Desktop Users">
      <Members><Member name="CORP\Domain Users" action="ADD" sid="s-1-5-21-1-2-3-513"/></Members>
    </Properties>
  </Group>
</Groups>`

func TestParseLocalGroups(t *testing.T) {
	got, err := parseLocalGroups(utf16LE(strings.Replace(localGroupsXML, "utf-8", "utf-16", 1)), "Machine/Preferences/Groups/Groups.xml")
	if err != nil || len(got) != 2 {
		t.Fatalf("%+v, %v", got, err)
	}
	a := got[0]
	if a.GroupSID != "S-1-5-32-544" || a.Action != "U" || !a.DeleteAllUsers || a.DeleteAllGroups || !a.Filtered || a.Disabled ||
		len(a.Members) != 2 || a.Members[0].SID != "S-1-5-21-1-2-3-3503" || a.Members[1].Action != "REMOVE" ||
		a.File != "Machine/Preferences/Groups/Groups.xml" {
		t.Errorf("Administrateurs : %+v", a)
	}
	r := got[1]
	if !r.Disabled || r.Filtered || r.GroupSID != "" || r.GroupName != "Remote Desktop Users" || r.Members[0].SID != "S-1-5-21-1-2-3-513" {
		t.Errorf("Bureau à distance : %+v", r)
	}
	if _, err := parseLocalGroups([]byte("<Groups><Group><oops"), "f"); err == nil {
		t.Error("XML cassé : erreur attendue")
	}
}

func TestReadContentGroups(t *testing.T) {
	c, err := readContent(context.Background(), fstest.MapFS{
		"Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf": {Data: utf16LE(gptTmplGroups)},
		"machine/preferences/groups/groups.xml":            {Data: []byte(localGroupsXML)},
		"User/Preferences/Groups/Groups.xml":               {Data: []byte(localGroupsXML)}, // partie utilisateur : pas de groupes locaux
		"Machine/Preferences/Groups/Broken/Groups.xml":     {Data: []byte("<Groups><Group><oops")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RestrictedGroups) != 3 || len(c.UserRights) != 1 || len(c.LocalGroups) != 2 || c.Error != "" {
		t.Errorf("contenu : %+v", c)
	}
}

const gptTmplOptions = "[Unicode]\r\nUnicode=yes\r\n" +
	"[Registry Values]\r\n" +
	"MACHINE\\System\\CurrentControlSet\\Services\\NTDS\\Parameters\\LDAPServerIntegrity=4,2\r\n" +
	"MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel = 4, 5\r\n" +
	"MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\LegalNoticeText=7,Ligne 1,Ligne 2\r\n" +
	"USER\\x=4,1\r\nMACHINE\\Bad=x,1\r\n" +
	"[Service General Setting]\r\n" +
	"\"Spooler\",4,\"D:AR(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\"\r\n" +
	"\"RemoteRegistry\", 2, \"\"\r\nmal formé\r\n"

func TestParseSecurityOptions(t *testing.T) {
	rv := parseRegistryValues(gptTmplOptions)
	if len(rv) != 3 || rv[0].Key != `System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity` || rv[0].Type != 4 || rv[0].Value != "2" ||
		rv[1].Value != "5" || rv[2].Type != 7 || rv[2].Value != "Ligne 1,Ligne 2" {
		t.Errorf("valeurs de registre : %+v", rv)
	}
	sv := parseServices(gptTmplOptions)
	if len(sv) != 2 || sv[0].Name != "Spooler" || sv[0].Start != 4 || sv[1].Name != "RemoteRegistry" || sv[1].Start != 2 {
		t.Errorf("services : %+v", sv)
	}
}
