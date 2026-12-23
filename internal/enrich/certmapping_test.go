// internal/enrich/certmapping_test.go
package enrich

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestStrongMapping(t *testing.T) {
	for _, c := range []struct {
		name            string
		build, ubr, key int
		want            string
	}{
		{"septembre 2025 ignore la valeur", 20348, 4171, 1, StrongMappingEnforced},
		{"septembre 2025 sans valeur", 17763, 7800, -1, StrongMappingEnforced},
		{"février 2025 sans valeur", 20348, 3207, -1, StrongMappingEnforced},
		{"février 2025 compatibilité", 20348, 3300, 1, StrongMappingCompatibility},
		{"avant février 2025 sans valeur", 20348, 2700, -1, StrongMappingCompatibility},
		{"avant février 2025 valeur 2", 14393, 7000, 2, StrongMappingEnforced},
		{"désactivé", 14393, 7000, 0, StrongMappingDisabled},
		{"build plus récent", 28000, 1, 1, StrongMappingEnforced},
		{"UBR inconnu sans valeur", 20348, -1, -1, StrongMappingUnknown},
		{"UBR inconnu valeur 1", 20348, -1, 1, StrongMappingCompatibility},
		{"2012 R2 sans valeur", 9600, 100, -1, StrongMappingUnknown},
		{"rien de connu", 0, -1, -1, StrongMappingUnknown},
		{"valeur non documentée", 20348, 100, 7, StrongMappingUnknown},
	} {
		got, reason := strongMapping(c.build, c.ubr, c.key)
		if got != c.want || reason == "" {
			t.Errorf("%s : %s (%s), attendu %s", c.name, got, reason, c.want)
		}
	}
}

func TestBuildFromOSVersion(t *testing.T) {
	if b := buildFromOSVersion("10.0 (20348)"); b != 20348 {
		t.Fatalf("build %d", b)
	}
	if b := buildFromOSVersion(""); b != 0 {
		t.Fatalf("build %d", b)
	}
}

func TestApplyCertMapping(t *testing.T) {
	u := func(v uint32) *uint32 { return &v }
	// Registre lu : 2022 de janvier 2025, valeur 1, Schannel avec UPN.
	h := DCHardening{}
	applyCertMapping(&h, &model.DCRegistry{BuildNumber: "20348", UBR: u(3000), StrongCertBinding: u(1), CertificateMappingMethods: u(0x1F)}, nil, "10.0 (20348)")
	if h.StrongMapping != StrongMappingCompatibility || h.WindowsVersion != "20348.3000" || !h.SchannelUPNMapping {
		t.Fatalf("%+v", h)
	}
	if !strings.Contains(h.StrongMappingReason, "registre du DC") || !strings.Contains(h.SchannelMappingLabel, "UPN") {
		t.Fatalf("%+v", h)
	}
	// Registre lu, rien de configuré, à jour : application complète, Schannel par défaut.
	h = DCHardening{}
	applyCertMapping(&h, &model.DCRegistry{BuildNumber: "20348", UBR: u(4300)}, nil, "")
	if !h.StrongMappingEnforced || h.SchannelUPNMapping || h.SchannelMapping != 0x18 {
		t.Fatalf("%+v", h)
	}
	// Registre non lu : version LDAP seule, mode inconnu.
	h = DCHardening{}
	applyCertMapping(&h, nil, nil, "10.0 (20348)")
	if h.StrongMapping != StrongMappingUnknown || h.WindowsVersion != "20348" {
		t.Fatalf("%+v", h)
	}
}
