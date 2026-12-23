// internal/collector/sysvol/fuzz_test.go
//
// Fuzzing des analyseurs de contenu SYSVOL. SYSVOL est modifiable par les
// administrateurs de GPO : un fichier hostile ne doit jamais faire paniquer
// la collecte ni conserver un secret en clair.
package sysvol

import "testing"

// FuzzSysvolParsers soumet la même entrée à tous les analyseurs de texte et
// de binaire ; seule l'absence de panique est vérifiée.
func FuzzSysvolParsers(f *testing.F) {
	f.Add([]byte("[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544,DOM\\x\r\n"))
	f.Add([]byte("[Group Membership]\n*S-1-5-32-544__Members = *S-1-5-21-1-2-3-500\n"))
	f.Add([]byte(`<Groups><Group name="a"><Properties cpassword="AAAA" userName="u"/></Group></Groups>`))
	f.Add([]byte("net use Z: \\\\srv\\share /user:dom\\u P@ssw0rd\r\n"))
	f.Add([]byte("PReg\x01\x00\x00\x00[a;b;\x01\x00\x00\x00;\x04\x00\x00\x00;\x01\x00\x00\x00]"))
	f.Add([]byte("\xff\xfe[\x00S\x00]\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		text := decodeText(data)
		_ = parsePrivilegeRights(text)
		_ = parseGroupMembership(text)
		_ = parseAuditCSV(text)
		_ = iniSections(text)
		_ = parseRegistryValues(text)
		_ = parseServices(text)
		_ = parseKerberosPolicy(text)
		_ = parseEventAudit(text)
		_ = scanScript(text, "x.bat")
		_, _ = parseRegistryPol(data)
		_, _ = parseGPPRegistry(data)
		_, _ = parseLocalGroups(data, "Groups.xml")
		_, _ = parseGPP(data, "Groups.xml", "Machine")
		_, _ = decryptGPP(string(data))
	})
}
