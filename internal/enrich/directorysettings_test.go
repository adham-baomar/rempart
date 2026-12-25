// internal/enrich/directorysettings_test.go

package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestDSHeuristicsIssues(t *testing.T) {
	at := func(chars map[int]byte) string {
		v := []byte("00000000010000000002000000000")
		for pos, c := range chars {
			v[pos-1] = c
		}
		return string(v)
	}
	for _, tc := range []struct {
		value string
		want  []string // fragment attendu par réglage signalé
	}{
		{"", nil},
		{"0000000", nil},
		{at(nil), nil},
		{"0000002", []string{"anonymes"}},
		{at(map[int]byte{16: '1'}), []string{"AdminSDHolder"}},
		{at(map[int]byte{16: 'f'}), []string{"16e caractère = f"}},
		{at(map[int]byte{28: '1', 29: '1'}), nil},
		{at(map[int]byte{7: '2', 28: '2', 29: '2'}), []string{"anonymes", "28e", "29e"}},
	} {
		got := dsHeuristicsIssues(tc.value)
		if len(got) != len(tc.want) {
			t.Errorf("%q : %v", tc.value, got)
			continue
		}
		for i := range got {
			if !strings.Contains(got[i], tc.want[i]) {
				t.Errorf("%q : %q sans %q", tc.value, got[i], tc.want[i])
			}
		}
	}
}

func TestWeakCertMappings(t *testing.T) {
	weak := []string{
		"X509:<I>DC=test,DC=corp,CN=CA<S>CN=alice",
		"X509:<S>CN=alice",
		"x509:<RFC822>alice@corp.test",
		"X509:<I>DC=test,DC=corp,CN=CA",
	}
	strong := []string{
		"X509:<I>DC=test,DC=corp,CN=CA<SR>0a1b",
		"X509:<SKI>0a1b",
		"X509:<SHA1-PUKEY>0a1b",
		"Kerberos:alice@AUTRE.TEST",
		"",
	}
	got := weakCertMappings(append(slices.Clone(strong), weak...))
	if !slices.Equal(got, weak) {
		t.Errorf("faibles : %v", got)
	}
}

func TestLegacyProtocols(t *testing.T) {
	one, zero := uint32(1), uint32(0)
	for _, tc := range []struct {
		name      string
		reg       *model.DCRegistry
		build     int
		smb, wdig bool
	}{
		{"build récent, rien de configuré", nil, 20348, false, false},
		{"build inconnu", nil, 0, false, false},
		{"2016 sans valeur SMB1", nil, 14393, true, false},
		{"2012 sans valeurs", nil, 9200, true, true},
		{"DC lu, valeurs à 1", &model.DCRegistry{LegacyRead: true, SMB1: &one, WDigestUseLogonCredential: &one}, 20348, true, true},
		{"DC lu, SMB1 = 0 sur 2016", &model.DCRegistry{LegacyRead: true, SMB1: &zero, BuildNumber: "14393"}, 0, false, false},
		{"DC lu sans valeur, build du registre", &model.DCRegistry{LegacyRead: true, BuildNumber: "14393"}, 0, true, false},
		{"snapshot antérieur : registre ignoré", &model.DCRegistry{SMB1: &one}, 20348, false, false},
	} {
		h := HostHardening{}
		h.applyLegacyProtocols(tc.reg, nil, tc.build)
		if h.SMB1Enabled != tc.smb || h.WDigestEnabled != tc.wdig {
			t.Errorf("%s : SMB1 %v (%s), WDigest %v (%s)", tc.name, h.SMB1Enabled, h.SMB1Label, h.WDigestEnabled, h.WDigestLabel)
		}
		if (h.SMB1Enabled && h.SMB1Label == "") || (h.WDigestEnabled && h.WDigestLabel == "") {
			t.Errorf("%s : libellé manquant", tc.name)
		}
	}
	if windowsBuild("10.0 (20348)") != 20348 || windowsBuild("6.1") != 0 || windowsBuild("") != 0 {
		t.Error("windowsBuild")
	}
}

// enrichKDSRootKeys : SYSTEM et Admins du domaine sont attendus, un compte
// ordinaire est signalé.
func TestKDSRootKeys(t *testing.T) {
	snap := testKDSSnapshot(t)
	d := NewDirectory(snap)
	keys, warnings := enrichKDSRootKeys(snap, d)
	if len(warnings) != 0 || len(keys) != 2 {
		t.Fatalf("clés %+v, avertissements %v", keys, warnings)
	}
	if len(keys[0].ForeignPrincipals) != 0 {
		t.Errorf("défaut : %v", keys[0].ForeignPrincipals)
	}
	if len(keys[1].ForeignPrincipals) != 1 {
		t.Errorf("ouverte : %v", keys[1].ForeignPrincipals)
	}
}

func testKDSSnapshot(t *testing.T) *model.Snapshot {
	t.Helper()
	system := winsec.MustParseSIDString("S-1-5-18")
	full := allow(system, winsec.DSGenericAll)
	da := allow(sidDA, winsec.DSGenericAll)
	return &model.Snapshot{
		Domain: model.Domain{DNSName: "corp.test", SID: dom},
		Users:  []model.User{user("alice", sidAlice, 513, true)},
		Forest: &model.Forest{RootDomain: "corp.test", KDSRootKeys: []model.Object{
			{Name: "defaut", SecurityDescriptor: sd(t, sidDA, full, da)},
			{Name: "ouverte", SecurityDescriptor: sd(t, sidDA, full, da, allow(sidAlice, winsec.RightDSReadProperty))},
		}},
	}
}
