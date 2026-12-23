// internal/enrich/smbencryption_test.go
//
// Chiffrement SMB des DC : relevé du lab (rien d'écrit = défauts), serveur
// exigé, exigé mais clients en clair acceptés, valeur poussée par GPO quand
// le registre n'est pas lu, client SMB (stratégie > local, build 26100).
package enrich

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestApplySMBEncryption(t *testing.T) {
	u := func(v uint32) *uint32 { return &v }
	gpp := []appliedGPO{{rank: 1, gpo: &model.GPO{DisplayName: "SMB chiffré", Content: &model.GPOContent{RegistryValues: []model.RegistryValue{
		{Key: `SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\EncryptData`, Type: 4, Value: "1"},
	}}}}}
	cases := []struct {
		name                 string
		reg                  *model.DCRegistry
		gpos                 []appliedGPO
		build                int
		server, client, supp bool
		label, origin        string
	}{
		{"lab 2022 non configuré", &model.DCRegistry{}, nil, 20348, false, false, false,
			"chiffrement non exigé (EncryptData = 0)", "non pris en charge (build 20348"},
		{"lab 2022 EncryptData 0 écrit", &model.DCRegistry{SMBEncryptData: u(0)}, nil, 20348, false, false, false,
			"chiffrement non exigé", "non pris en charge"},
		{"serveur exigé", &model.DCRegistry{SMBEncryptData: u(1)}, nil, 20348, true, false, false,
			"clients sans chiffrement refusés", ""},
		{"exigé, clair accepté", &model.DCRegistry{SMBEncryptData: u(1), SMBRejectUnencrypted: u(0)}, nil, 20348, false, false, false,
			"clients sans chiffrement acceptés (RejectUnencryptedAccess = 0, source : registre du DC)", ""},
		{"registre illisible, GPP", &model.DCRegistry{Error: "accès refusé"}, gpp, 0, true, false, false,
			"refusés", "non évalué (version de Windows inconnue)"},
		{"2025 stratégie", &model.DCRegistry{SMBClientRequireEncPolicy: u(1), SMBClientRequireEncryption: u(0)}, nil, 26100, false, true, true,
			"", "stratégie lue dans le registre du DC"},
		{"2025 stratégie désactivée l'emporte", &model.DCRegistry{SMBClientRequireEncPolicy: u(0), SMBClientRequireEncryption: u(1)}, nil, 26100, false, false, true,
			"", "stratégie"},
		{"2025 local", &model.DCRegistry{SMBClientRequireEncryption: u(1)}, nil, 26100, false, true, true,
			"", "réglage local"},
		{"2025 non configuré", &model.DCRegistry{}, nil, 26100, false, false, true,
			"", "non configuré : défaut de Windows"},
	}
	for _, c := range cases {
		h := DCHardening{WindowsBuild: c.build}
		applySMBEncryption(&h, c.reg, c.gpos)
		if h.SMBEncryptionRequired != c.server || h.SMBClientEncryptionRequired != c.client || h.SMBClientEncryptionSupported != c.supp {
			t.Errorf("%s : serveur %v client %v pris en charge %v", c.name, h.SMBEncryptionRequired, h.SMBClientEncryptionRequired, h.SMBClientEncryptionSupported)
		}
		if !strings.Contains(h.SMBEncryptionLabel, c.label) || !strings.Contains(h.SMBClientEncryptionOrigin, c.origin) {
			t.Errorf("%s : libellé %q, origine client %q", c.name, h.SMBEncryptionLabel, h.SMBClientEncryptionOrigin)
		}
	}
	h := DCHardening{}
	applySMBEncryption(&h, &model.DCRegistry{Error: "x"}, gpp)
	if h.SMBEncryptionOrigin != "GPO « SMB chiffré »" {
		t.Errorf("origine GPP : %q", h.SMBEncryptionOrigin)
	}
}
