// internal/enrich/legacyprotocols.go
//
// Protocoles hérités sur chaque ordinateur Windows actif (collection
// host_hardening) : SMBv1 côté serveur et WDigest.
//
//   - SMB1 (LanmanServer\Parameters) : sans la valeur, SMBv1 est installé et
//     actif par défaut avant le build 16299 (Windows Server 2016 et
//     antérieurs) ; les versions suivantes ne l'installent plus. Limite : une
//     mise à niveau sur place peut l'avoir conservé sans écrire la valeur, ce
//     que ni les GPO ni l'annuaire ne montrent.
//   - UseLogonCredential (SecurityProviders\WDigest) : à 1, LSASS garde le mot
//     de passe réutilisable en mémoire. Absente, la valeur vaut 0 depuis le
//     build 9600 (Windows Server 2012 R2) et 1 avant.
//
// Ordre : registre (DC lu) > GPO > défaut de Windows.
package enrich

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	buildNoSMB1ByDefault    = 16299
	buildNoWDigestByDefault = 9600
)

// windowsBuild extrait le build de operatingSystemVersion (« 10.0 (20348) ») ;
// 0 s'il est absent ou illisible.
func windowsBuild(v string) int {
	_, rest, ok := strings.Cut(v, "(")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimSpace(rest), ")"))
	if err != nil {
		return 0
	}
	return n
}

// applyLegacyProtocols renseigne SMBv1 et WDigest. build vaut 0 s'il est
// inconnu : l'absence de la valeur n'est alors pas signalée.
func (h *HostHardening) applyLegacyProtocols(reg *model.DCRegistry, gpos []appliedGPO, build int) {
	if reg != nil && !reg.LegacyRead {
		reg = nil // snapshot antérieur : ces valeurs n'ont pas été lues
	}
	if reg != nil && reg.Error == "" {
		if n, err := strconv.Atoi(reg.BuildNumber); err == nil {
			build = n
		}
	}
	smb := optionalSetting(reg, func(r *model.DCRegistry) *uint32 { return r.SMB1 }, gpos,
		registryValue(model.RegLanManServer, model.ValSMB1), func(a, b int) bool { return a > b })
	h.SMB1, h.SMB1Origin = smb.value, smb.origin
	switch {
	case smb.value == notConfigured && build > 0 && build < buildNoSMB1ByDefault:
		h.SMB1Enabled = true
		h.SMB1Label = fmt.Sprintf("SMBv1 non désactivé explicitement (actif par défaut sur le build %d)", build)
	case smb.value != notConfigured && smb.value != 0:
		h.SMB1Enabled, h.SMB1Label = true, "SMBv1 activé"
	}

	wd := optionalSetting(reg, func(r *model.DCRegistry) *uint32 { return r.WDigestUseLogonCredential }, gpos,
		registryValue(model.RegWDigest, model.ValUseLogonCredential), func(a, b int) bool { return a > b })
	h.WDigest, h.WDigestOrigin = wd.value, wd.origin
	switch {
	case wd.value == notConfigured && build > 0 && build < buildNoWDigestByDefault:
		h.WDigestEnabled = true
		h.WDigestLabel = fmt.Sprintf("WDigest actif par défaut sur le build %d", build)
	case wd.value != notConfigured && wd.value != 0:
		h.WDigestEnabled, h.WDigestLabel = true, "WDigest conserve les mots de passe en mémoire (UseLogonCredential = 1)"
	}
}
