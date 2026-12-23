// internal/enrich/certmapping.go
//
// Mappage des certificats sur les contrôleurs de domaine (v1.8).
//
// Mappage fort côté KDC (KB5014754) : le mode effectif dépend de la valeur
// StrongCertificateBindingEnforcement (clé Services\Kdc) et du niveau de mise
// à jour du DC (build et UBR) :
//
//   - mises à jour du 9 septembre 2025 ou ultérieures : la valeur n'est plus
//     prise en charge, l'application complète est imposée ;
//   - mises à jour du 11 février 2025 ou ultérieures : un DC sans la valeur
//     passe en application complète ; 1 rétablit le mode compatibilité ;
//   - avant : sans la valeur, mode compatibilité.
//
// Builds de référence (support.microsoft.com/kb/5014754 et historiques des
// mises à jour) : voir certMappingBuilds. Un build plus récent que tous ceux du
// tableau est réputé en application complète ; un build plus ancien ou
// inconnu sans valeur explicite donne un mode indéterminé.
//
// Côté Schannel, CertificateMappingMethods porte le masque des méthodes de
// mappage ; le bit 0x4 (UPN) est le mappage faible exploité par ESC10. Sans
// valeur, le défaut depuis les mises à jour de mai 2022 est 0x18 (S4U2Self).
package enrich

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// Modes de mappage fort effectifs.
const (
	StrongMappingEnforced      = "enforced"
	StrongMappingCompatibility = "compatibility"
	StrongMappingDisabled      = "disabled"
	StrongMappingUnknown       = "unknown"
)

// Masques Schannel CertificateMappingMethods.
const (
	SchannelMapUPN       = 0x4
	defaultSchannelMap   = 0x18
	defaultStrongBinding = -1 // valeur absente
)

// certMappingBuild : révisions (UBR) des mises à jour de février et de
// septembre 2025 pour un build de Windows Server.
type certMappingBuild struct {
	name          string
	feb2025, sept int
}

// certMappingBuilds : builds de Windows Server pris en charge.
var certMappingBuilds = map[int]certMappingBuild{
	14393: {"Windows Server 2016", 7785, 8422},
	17763: {"Windows Server 2019", 6893, 7792},
	20348: {"Windows Server 2022", 3207, 4171},
	25398: {"Windows Server 23H2", 1425, 1849},
	26100: {"Windows Server 2025", 3194, 6584},
}

var osVersionBuild = regexp.MustCompile(`\((\d+)\)`)

// buildFromOSVersion lit le build dans operatingSystemVersion (« 10.0 (20348) »).
func buildFromOSVersion(v string) int {
	m := osVersionBuild.FindStringSubmatch(v)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// strongMapping calcule le mode effectif. key vaut -1 si la valeur est
// absente ; ubr vaut -1 s'il est inconnu.
func strongMapping(build, ubr, key int) (mode, reason string) {
	maxBuild := 0
	for b := range certMappingBuilds {
		maxBuild = max(maxBuild, b)
	}
	ref, known := certMappingBuilds[build]
	version := ""
	if build > 0 {
		version = fmt.Sprintf("build %d", build)
		if ubr >= 0 {
			version = fmt.Sprintf("build %d.%d", build, ubr)
		}
	}
	switch {
	case build > maxBuild:
		return StrongMappingEnforced, version + " postérieur aux mises à jour de septembre 2025 : application complète imposée"
	case known && ubr >= ref.sept:
		return StrongMappingEnforced, version + " à jour de septembre 2025 ou après : application complète imposée"
	}
	keyLabel := "StrongCertificateBindingEnforcement"
	switch key {
	case 2:
		return StrongMappingEnforced, keyLabel + " = 2 (application complète)"
	case 1:
		return StrongMappingCompatibility, keyLabel + " = 1 (mode compatibilité)" + suffixVersion(version)
	case 0:
		return StrongMappingDisabled, keyLabel + " = 0 (désactivé)" + suffixVersion(version)
	case defaultStrongBinding:
	default:
		return StrongMappingUnknown, fmt.Sprintf("%s = %d (valeur non documentée)", keyLabel, key) + suffixVersion(version)
	}
	switch {
	case known && ubr >= ref.feb2025:
		return StrongMappingEnforced, version + " à jour de février 2025, valeur absente : application complète"
	case known && ubr >= 0:
		return StrongMappingCompatibility, version + " antérieur aux mises à jour de février 2025, valeur absente : mode compatibilité"
	case build > 0 && build < 14393:
		return StrongMappingUnknown, version + " non référencé (antérieur à Windows Server 2016), valeur absente"
	}
	return StrongMappingUnknown, "niveau de mise à jour du DC inconnu (registre non lu), valeur absente"
}

func suffixVersion(v string) string {
	if v == "" {
		return ""
	}
	return ", " + v
}

// schannelMethods décrit un masque CertificateMappingMethods.
func schannelMethods(v int) string {
	var parts []string
	for _, m := range []struct {
		bit  int
		name string
	}{{0x1, "sujet/émetteur"}, {0x2, "émetteur"}, {0x4, "UPN"}, {0x8, "S4U2Self"}, {0x10, "S4U2Self explicite"}} {
		if v&m.bit != 0 {
			parts = append(parts, m.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%X (aucune méthode)", v)
	}
	return fmt.Sprintf("0x%X (%s)", v, strings.Join(parts, ", "))
}

// applyCertMapping renseigne les champs de mappage de h.
func applyCertMapping(h *DCHardening, reg *model.DCRegistry, gpos []appliedGPO, osVersion string) {
	regOK := reg != nil && reg.Error == ""
	build, ubr := buildFromOSVersion(osVersion), -1
	if regOK {
		if b, err := strconv.Atoi(reg.BuildNumber); err == nil {
			build = b
		}
		if reg.UBR != nil {
			ubr = int(*reg.UBR)
		}
	}
	h.WindowsBuild = build
	if build > 0 && ubr >= 0 {
		h.WindowsVersion = fmt.Sprintf("%d.%d", build, ubr)
	} else if build > 0 {
		h.WindowsVersion = strconv.Itoa(build)
	}
	key := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.StrongCertBinding }, gpos,
		registryValue(model.RegKdc, model.ValStrongCertBinding), lower, defaultStrongBinding)
	keyVal := key.value
	// Une valeur absente du registre lu reste « absente » (défaut selon la version).
	h.StrongMapping, h.StrongMappingReason = strongMapping(build, ubr, keyVal)
	if keyVal != defaultStrongBinding {
		h.StrongMappingReason += " (source : " + key.origin + ")"
	}
	h.StrongMappingEnforced = h.StrongMapping == StrongMappingEnforced
	sch := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.CertificateMappingMethods }, gpos,
		registryValue(model.RegSchannel, model.ValCertificateMappingMethods),
		func(a, b int) bool { return a&SchannelMapUPN != 0 && b&SchannelMapUPN == 0 }, defaultSchannelMap)
	h.SchannelMapping, h.SchannelMappingLabel, h.SchannelMappingOrigin = sch.value, schannelMethods(sch.value), sch.origin
	h.SchannelUPNMapping = sch.value&SchannelMapUPN != 0
}
