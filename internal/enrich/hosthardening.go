// internal/enrich/hosthardening.go
//
// Durcissement des ordinateurs Windows actifs (contrôleurs de domaine,
// serveurs membres et postes de travail) : collection host_hardening, un
// objet par ordinateur.
//
// Un ordinateur est retenu s'il est activé, sous Windows, et soit DC, soit
// connecté au domaine depuis 90 jours au plus (lastLogonTimestamp).
//
// Les serveurs membres et les postes ne sont pas interrogés : leurs valeurs
// viennent des GPO qui s'appliquent à eux (GptTmpl.inf et Registry.pol, source
// smb_gpo_content), selon la priorité décrite dans dchardening.go, à défaut
// du défaut de Windows (depuis Windows 7 / Server 2008 R2). Une valeur posée
// localement (registre, stratégie locale, image maîtresse) n'est donc pas
// vue. Pour les DC, le registre lu (source rpc_dc_registry) l'emporte.
//
// NTLM (v1.5, étape 1) :
//
//   - LmCompatibilityLevel (Lsa) : ce que le poste envoie comme client. Sous
//     3, il envoie des réponses NTLMv1 (et LM sous 2), capturables puis
//     ramenées au hachage NT ; défaut 3 ;
//   - NoLMHash (Lsa) : 0 = le hachage LM du mot de passe est encore stocké à
//     chaque changement ; défaut 1 ;
//   - NTLMMinClientSec et NTLMMinServerSec (Lsa\MSV1_0) : sécurité de session
//     minimale ; il faut 0x20080000 (sécurité de session NTLMv2 et
//     chiffrement 128 bits) ; défaut 0x20000000 (128 bits seulement) ;
//   - RestrictSendingNTLMTraffic, AuditReceivingNTLMTraffic (Lsa\MSV1_0) et,
//     sur les DC, AuditNTLMInDomain (Netlogon\Parameters) : restriction et
//     audit de NTLM ; défaut 0 (ni audit ni restriction).
//
// Protection de LSA et Credential Guard (v1.5, étape 2) :
//
//   - RunAsPPL : stratégie « Configure LSASS to run as a protected process »
//     (Policies\Microsoft\Windows\System), sinon valeur directe (Lsa, par
//     préférence de registre en général) ; 1 avec verrou UEFI, 2 sans verrou,
//     0 désactivée. Non configurée, elle est désactivée, sauf sur une
//     nouvelle installation de Windows 11 22H2 ou plus récent compatible HVCI
//     où elle est active par défaut : cas signalé à part (non vérifiable par
//     l'annuaire) ;
//   - Credential Guard (hors DC, où il n'apporte rien) : LsaCfgFlags et
//     EnableVirtualizationBasedSecurity de la stratégie DeviceGuard
//     (Policies\Microsoft\Windows\DeviceGuard), sinon valeurs directes
//     (Lsa\LsaCfgFlags, Control\DeviceGuard) ; 1 avec verrou UEFI, 2 sans
//     verrou, 0 désactivé. Non configuré, il est actif par défaut sur
//     Windows 11 22H2+ Entreprise ou Éducation et sur Windows Server 2025
//     membres d'un domaine si le matériel le permet (état « default »).
//
// Les préférences de registre soumises à un ciblage ne sont pas retenues.
package enrich

import (
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// Rôles d'un ordinateur.
const (
	RoleDC          = "dc"
	RoleServer      = "server"
	RoleWorkstation = "workstation"
)

// Défauts de Windows (non configuré) et masques NTLM.
const (
	defaultNoLMHash        = 1
	defaultNTLMMinSec      = 0x20000000
	ntlmSecNTLMv2          = 0x00080000
	ntlmSec128             = 0x20000000
	ntlmSecRequired        = ntlmSecNTLMv2 | ntlmSec128
	defaultRestrictSending = 0
	defaultAuditNTLM       = 0
	activeComputerDays     = 90
)

// HostHardening est le durcissement effectif d'un ordinateur Windows actif.
type HostHardening struct {
	Name            string `json:"name" expr:"name"`
	DNSHostName     string `json:"dnsHostName" expr:"dnsHostName"`
	OperatingSystem string `json:"operatingSystem" expr:"operatingSystem"`
	// Role : dc, server ou workstation ; RoleLabel en clair.
	Role      string `json:"role" expr:"role"`
	RoleLabel string `json:"roleLabel" expr:"roleLabel"`
	// Tier : tier0, tier1, tier2 ou vide (voir tier1.go).
	Tier string `json:"tier" expr:"tier"`
	// RegistryRead : registre lu (DC seulement) ; sinon valeurs des GPO.
	RegistryRead bool `json:"registryRead" expr:"registryRead"`
	// GPOs : GPO dont la partie ordinateur s'applique, de la plus forte à la
	// plus faible priorité.
	GPOs []string `json:"gpos" expr:"gpos"`

	// LmCompatibilityLevel côté client : SendsNTLMv1 sous 3, SendsLM sous 2.
	LmCompatibilityLevel  int    `json:"lmCompatibilityLevel" expr:"lmCompatibilityLevel"`
	LmCompatibilityOrigin string `json:"lmCompatibilityOrigin" expr:"lmCompatibilityOrigin"`
	SendsNTLMv1           bool   `json:"sendsNtlmv1" expr:"sendsNtlmv1"`
	SendsLM               bool   `json:"sendsLm" expr:"sendsLm"`
	// NoLMHash : StoresLMHash quand il vaut 0.
	NoLMHash       int    `json:"noLmHash" expr:"noLmHash"`
	NoLMHashOrigin string `json:"noLmHashOrigin" expr:"noLmHashOrigin"`
	StoresLMHash   bool   `json:"storesLmHash" expr:"storesLmHash"`
	// Sécurité de session NTLM minimale (client et serveur) ;
	// NTLMSessionSecure : les deux exigent NTLMv2 et 128 bits ;
	// NTLMSessionGaps : manques, en clair.
	NTLMMinClientSec       int      `json:"ntlmMinClientSec" expr:"ntlmMinClientSec"`
	NTLMMinClientSecOrigin string   `json:"ntlmMinClientSecOrigin" expr:"ntlmMinClientSecOrigin"`
	NTLMMinServerSec       int      `json:"ntlmMinServerSec" expr:"ntlmMinServerSec"`
	NTLMMinServerSecOrigin string   `json:"ntlmMinServerSecOrigin" expr:"ntlmMinServerSecOrigin"`
	NTLMSessionSecure      bool     `json:"ntlmSessionSecure" expr:"ntlmSessionSecure"`
	NTLMSessionGaps        []string `json:"ntlmSessionGaps" expr:"ntlmSessionGaps"`
	// Restriction du NTLM sortant (0 tout autoriser, 1 auditer, 2 refuser).
	RestrictSendingNTLM       int    `json:"restrictSendingNtlm" expr:"restrictSendingNtlm"`
	RestrictSendingNTLMOrigin string `json:"restrictSendingNtlmOrigin" expr:"restrictSendingNtlmOrigin"`
	// Audit du NTLM entrant (0 non, 1 comptes du domaine, 2 tous).
	AuditReceivingNTLM       int    `json:"auditReceivingNtlm" expr:"auditReceivingNtlm"`
	AuditReceivingNTLMOrigin string `json:"auditReceivingNtlmOrigin" expr:"auditReceivingNtlmOrigin"`
	// AuditNTLMInDomain (DC seulement, -1 ailleurs) : 0 non, 1 à 7 selon la
	// portée ; NTLMAudited : un DC audite NTLM (dans le domaine ou en entrée).
	AuditNTLMInDomain       int    `json:"auditNtlmInDomain" expr:"auditNtlmInDomain"`
	AuditNTLMInDomainOrigin string `json:"auditNtlmInDomainOrigin" expr:"auditNtlmInDomainOrigin"`
	NTLMAudited             bool   `json:"ntlmAudited" expr:"ntlmAudited"`

	// Protection de LSA : RunAsPPL effectif (-1 non configuré), origine,
	// LSAProtected (1 ou 2), état (uefi, enabled, disabled, default-client,
	// not-configured) et libellé.
	RunAsPPL           int    `json:"runAsPpl" expr:"runAsPpl"`
	RunAsPPLOrigin     string `json:"runAsPplOrigin" expr:"runAsPplOrigin"`
	LSAProtected       bool   `json:"lsaProtected" expr:"lsaProtected"`
	LSAProtectionState string `json:"lsaProtectionState" expr:"lsaProtectionState"`
	LSAProtectionLabel string `json:"lsaProtectionLabel" expr:"lsaProtectionLabel"`
	// Credential Guard (hors DC) : LsaCfgFlags et VBS effectifs (-1 non
	// configuré), origines, état (uefi, enabled, disabled, default,
	// not-configured, n/a pour un DC) et libellé.
	LsaCfgFlags            int    `json:"lsaCfgFlags" expr:"lsaCfgFlags"`
	LsaCfgFlagsOrigin      string `json:"lsaCfgFlagsOrigin" expr:"lsaCfgFlagsOrigin"`
	VBS                    int    `json:"vbs" expr:"vbs"`
	VBSOrigin              string `json:"vbsOrigin" expr:"vbsOrigin"`
	CredentialGuardState   string `json:"credentialGuardState" expr:"credentialGuardState"`
	CredentialGuardLabel   string `json:"credentialGuardLabel" expr:"credentialGuardLabel"`
	CredentialGuardEnabled bool   `json:"credentialGuardEnabled" expr:"credentialGuardEnabled"`

	// SMBv1 côté serveur (-1 non configuré) et WDigest (UseLogonCredential,
	// -1 non configuré), v2.2 ; *Label en clair quand la protection manque.
	SMB1           int    `json:"smb1" expr:"smb1"`
	SMB1Origin     string `json:"smb1Origin" expr:"smb1Origin"`
	SMB1Enabled    bool   `json:"smb1Enabled" expr:"smb1Enabled"`
	SMB1Label      string `json:"smb1Label" expr:"smb1Label"`
	WDigest        int    `json:"wdigest" expr:"wdigest"`
	WDigestOrigin  string `json:"wdigestOrigin" expr:"wdigestOrigin"`
	WDigestEnabled bool   `json:"wdigestEnabled" expr:"wdigestEnabled"`
	WDigestLabel   string `json:"wdigestLabel" expr:"wdigestLabel"`
}

// États de la protection de LSA et de Credential Guard.
const (
	StateUEFI          = "uefi"
	StateEnabled       = "enabled"
	StateDisabled      = "disabled"
	StateDefault       = "default"
	StateDefaultClient = "default-client"
	StateNotConfigured = "not-configured"
	StateNA            = "n/a"
	notConfigured      = -1
)

// firstValue lit dans une GPO la première des valeurs DWORD définie.
func firstValue(pairs ...[2]string) func(*model.GPOContent) (int, bool) {
	return func(c *model.GPOContent) (int, bool) {
		for _, p := range pairs {
			if v, ok := registryValue(p[0], p[1])(c); ok {
				return v, true
			}
		}
		return 0, false
	}
}

// optionalSetting : registre (DC lu) > GPO > non configuré (-1).
func optionalSetting(reg *model.DCRegistry, regVal func(*model.DCRegistry) *uint32, gpos []appliedGPO,
	get func(*model.GPOContent) (int, bool), lessSecure func(a, b int) bool) setting {
	if reg != nil && reg.Error == "" && regVal != nil {
		if v := regVal(reg); v != nil {
			return setting{int(*v), "registre du DC"}
		}
		return setting{notConfigured, "registre du DC (non configuré)"}
	}
	if s, ok := fromGPOs(gpos, get, lessSecure); ok {
		return s
	}
	return setting{notConfigured, "aucune GPO ne le configure"}
}

// enabledLess : une valeur de protection 0 (désactivée) est moins sûre
// qu'une autre ; entre 1 et 2, le verrou UEFI (1) est le plus sûr.
func enabledLess(a, b int) bool {
	rank := func(v int) int {
		switch v {
		case 1:
			return 2
		case 2:
			return 1
		}
		return 0
	}
	return rank(a) < rank(b)
}

// windows11Client : poste Windows 11 (défauts de sécurité plus récents).
func windows11Client(c Computer) bool {
	return !c.DomainController && strings.Contains(strings.ToLower(c.OperatingSystem), "windows 11")
}

// credentialGuardByDefault : système où Credential Guard est actif par
// défaut (matériel compatible) : Windows 11 Entreprise ou Éducation, Windows
// Server 2025 membre.
func credentialGuardByDefault(c Computer) bool {
	os := strings.ToLower(c.OperatingSystem)
	if c.DomainController {
		return false
	}
	if strings.Contains(os, "windows 11") {
		for _, ed := range []string{"enterprise", "entreprise", "education", "éducation"} {
			if strings.Contains(os, ed) {
				return true
			}
		}
		return false
	}
	return strings.Contains(os, "server 2025")
}

// applyLSAProtection renseigne la protection de LSA et Credential Guard.
func (h *HostHardening) applyLSAProtection(c Computer, reg *model.DCRegistry, gpos []appliedGPO) {
	ppl := optionalSetting(reg, func(r *model.DCRegistry) *uint32 {
		if r.RunAsPPLPolicy != nil {
			return r.RunAsPPLPolicy
		}
		return r.RunAsPPL
	}, gpos, firstValue([2]string{model.RegPolicySystem, model.ValRunAsPPL}, [2]string{model.RegLsa, model.ValRunAsPPL}), enabledLess)
	h.RunAsPPL, h.RunAsPPLOrigin = ppl.value, ppl.origin
	h.LSAProtected = ppl.value == 1 || ppl.value == 2
	switch {
	case ppl.value == 1:
		h.LSAProtectionState, h.LSAProtectionLabel = StateUEFI, "activée avec verrou UEFI"
	case ppl.value == 2:
		h.LSAProtectionState, h.LSAProtectionLabel = StateEnabled, "activée sans verrou UEFI"
	case ppl.value == notConfigured && windows11Client(c):
		h.LSAProtectionState, h.LSAProtectionLabel = StateDefaultClient, "non configurée (active par défaut seulement sur une nouvelle installation de Windows 11 compatible HVCI)"
	case ppl.value == notConfigured:
		h.LSAProtectionState, h.LSAProtectionLabel = StateNotConfigured, "non configurée (désactivée)"
	default:
		h.LSAProtectionState, h.LSAProtectionLabel = StateDisabled, fmt.Sprintf("désactivée (RunAsPPL = %d)", ppl.value)
	}

	h.LsaCfgFlags, h.VBS = notConfigured, notConfigured
	if c.DomainController {
		h.CredentialGuardState, h.CredentialGuardLabel = StateNA, "sans objet sur un contrôleur de domaine"
		return
	}
	flags := optionalSetting(nil, nil, gpos, firstValue([2]string{model.RegPolicyDeviceGuard, model.ValLsaCfgFlags},
		[2]string{model.RegLsa, model.ValLsaCfgFlags}), enabledLess)
	vbs := optionalSetting(nil, nil, gpos, firstValue([2]string{model.RegPolicyDeviceGuard, model.ValEnableVBS},
		[2]string{model.RegDeviceGuard, model.ValEnableVBS}), lower)
	h.LsaCfgFlags, h.LsaCfgFlagsOrigin, h.VBS, h.VBSOrigin = flags.value, flags.origin, vbs.value, vbs.origin
	switch {
	case flags.value == 0 || vbs.value == 0:
		h.CredentialGuardState, h.CredentialGuardLabel = StateDisabled, "désactivé par GPO"
	case flags.value == 1:
		h.CredentialGuardState, h.CredentialGuardLabel = StateUEFI, "activé avec verrou UEFI"
	case flags.value == 2:
		h.CredentialGuardState, h.CredentialGuardLabel = StateEnabled, "activé sans verrou UEFI"
	case flags.value == notConfigured && credentialGuardByDefault(c):
		h.CredentialGuardState, h.CredentialGuardLabel = StateDefault, "non configuré, actif par défaut sur ce système si le matériel le permet"
	case flags.value == notConfigured:
		h.CredentialGuardState, h.CredentialGuardLabel = StateNotConfigured, "non configuré (inactif sur ce système)"
	default:
		h.CredentialGuardState, h.CredentialGuardLabel = StateDisabled, fmt.Sprintf("valeur LsaCfgFlags = %d inconnue", flags.value)
	}
	h.CredentialGuardEnabled = h.CredentialGuardState == StateUEFI || h.CredentialGuardState == StateEnabled || h.CredentialGuardState == StateDefault
}

// hostRole classe un ordinateur d'après son compte et son système.
func hostRole(c Computer) (role, label string) {
	switch {
	case c.DomainController:
		return RoleDC, "contrôleur de domaine"
	case strings.Contains(strings.ToLower(c.OperatingSystem), "server"):
		return RoleServer, "serveur membre"
	}
	return RoleWorkstation, "poste de travail"
}

// activeWindowsHost : ordinateur retenu dans host_hardening.
func activeWindowsHost(c Computer) bool {
	if !c.Enabled || !strings.Contains(strings.ToLower(c.OperatingSystem), "windows") {
		return false
	}
	return c.DomainController || (c.LastLogonDays >= 0 && c.LastLogonDays <= activeComputerDays)
}

// hostSetting applique l'ordre registre (DC lu) > GPO > défaut de Windows.
func hostSetting(reg *model.DCRegistry, regVal func(*model.DCRegistry) *uint32, gpos []appliedGPO,
	path, name string, lessSecure func(a, b int) bool, def int) setting {
	if reg != nil && reg.Error == "" {
		return resolveSetting(reg, regVal, gpos, registryValue(path, name), lessSecure, def)
	}
	if s, ok := fromGPOs(gpos, registryValue(path, name), lessSecure); ok {
		return s
	}
	return setting{def, "défaut de Windows (aucune GPO ne le configure)"}
}

// fewerNTLMBits : a exige moins de garanties de session que b.
func fewerNTLMBits(a, b int) bool {
	return bits.OnesCount32(uint32(a)&ntlmSecRequired) < bits.OnesCount32(uint32(b)&ntlmSecRequired)
}

// ntlmGaps décrit ce qui manque à une valeur NTLMMin*Sec.
func ntlmGaps(side string, v int) []string {
	var out []string
	if v&ntlmSecNTLMv2 == 0 {
		out = append(out, side+" : sécurité de session NTLMv2 non exigée")
	}
	if v&ntlmSec128 == 0 {
		out = append(out, side+" : chiffrement 128 bits non exigé")
	}
	return out
}

// enrichHostHardening construit la collection host_hardening.
func enrichHostHardening(snap *model.Snapshot, computers []Computer) []HostHardening {
	out := []HostHardening{}
	regs := map[string]*model.DCRegistry{}
	for i := range snap.DCRegistry {
		r := &snap.DCRegistry[i]
		regs[strings.ToLower(r.Account)] = r
	}
	builds := map[string]int{}
	for _, c := range snap.Computers {
		builds[strings.ToLower(c.SAMAccountName)] = windowsBuild(c.OperatingSystemVersion)
	}
	for _, c := range computers {
		if !activeWindowsHost(c) {
			continue
		}
		var gpos []appliedGPO
		if snap.Containers != nil {
			gpos = gposAppliedTo(snap.Containers, snap.Domain.DN, c.DistinguishedName)
		}
		var reg *model.DCRegistry
		if c.DomainController {
			reg = regs[strings.ToLower(c.SAMAccountName)]
		}
		h := HostHardening{Name: c.SAMAccountName, DNSHostName: c.DNSHostName, OperatingSystem: c.OperatingSystem,
			Tier: c.Tier, RegistryRead: reg != nil && reg.Error == "", GPOs: gpoNamesByRank(gpos), AuditNTLMInDomain: -1}
		h.Role, h.RoleLabel = hostRole(c)

		lm := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.LmCompatibilityLevel }, gpos,
			model.RegLsa, model.ValLmCompat, lower, defaultLmCompat)
		h.LmCompatibilityLevel, h.LmCompatibilityOrigin = lm.value, lm.origin
		h.SendsNTLMv1, h.SendsLM = lm.value < 3, lm.value < 2

		nolm := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.NoLMHash }, gpos,
			model.RegLsa, model.ValNoLMHash, lower, defaultNoLMHash)
		h.NoLMHash, h.NoLMHashOrigin, h.StoresLMHash = nolm.value, nolm.origin, nolm.value == 0

		cli := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.NTLMMinClientSec }, gpos,
			model.RegMSV10, model.ValNTLMMinClientSec, fewerNTLMBits, defaultNTLMMinSec)
		srv := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.NTLMMinServerSec }, gpos,
			model.RegMSV10, model.ValNTLMMinServerSec, fewerNTLMBits, defaultNTLMMinSec)
		h.NTLMMinClientSec, h.NTLMMinClientSecOrigin = cli.value, cli.origin
		h.NTLMMinServerSec, h.NTLMMinServerSecOrigin = srv.value, srv.origin
		h.NTLMSessionGaps = append(ntlmGaps("client", cli.value), ntlmGaps("serveur", srv.value)...)
		if h.NTLMSessionGaps == nil {
			h.NTLMSessionGaps = []string{}
		}
		h.NTLMSessionSecure = len(h.NTLMSessionGaps) == 0

		rs := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.RestrictSendingNTLM }, gpos,
			model.RegMSV10, model.ValRestrictSendingNTLM, lower, defaultRestrictSending)
		h.RestrictSendingNTLM, h.RestrictSendingNTLMOrigin = rs.value, rs.origin
		ar := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.AuditReceivingNTLM }, gpos,
			model.RegMSV10, model.ValAuditReceivingNTLM, lower, defaultAuditNTLM)
		h.AuditReceivingNTLM, h.AuditReceivingNTLMOrigin = ar.value, ar.origin
		if h.Role == RoleDC {
			ad := hostSetting(reg, func(r *model.DCRegistry) *uint32 { return r.AuditNTLMInDomain }, gpos,
				model.RegNetlogonParameters, model.ValAuditNTLMInDomain, lower, defaultAuditNTLM)
			h.AuditNTLMInDomain, h.AuditNTLMInDomainOrigin = ad.value, ad.origin
			h.NTLMAudited = ad.value > 0 || ar.value > 0
		} else {
			h.NTLMAudited = ar.value > 0 || rs.value == 1
		}
		h.applyLSAProtection(c, reg, gpos)
		h.applyLegacyProtocols(reg, gpos, builds[strings.ToLower(c.SAMAccountName)])
		out = append(out, h)
	}
	return out
}

// gpoNamesByRank renvoie les noms des GPO, de la plus forte priorité à la
// plus faible (ordre stable pour une même priorité).
func gpoNamesByRank(gpos []appliedGPO) []string {
	out := make([]string, 0, len(gpos))
	sorted := slices.Clone(gpos)
	slices.SortStableFunc(sorted, func(a, b appliedGPO) int { return b.rank - a.rank })
	for _, a := range sorted {
		out = append(out, gpoLabel(a.gpo))
	}
	return out
}

// hostHardeningUnavailable explique pourquoi host_hardening ne peut pas être
// évaluée (contenu des GPO non lu), ou renvoie "".
func hostHardeningUnavailable(snap *model.Snapshot) string {
	if snap.Meta.HasSource(model.SourceSMBGPOContent) {
		return ""
	}
	return "le contenu des GPO (smb_gpo_content) n'a pas été collecté : relancer la collecte sous Windows avec --auth sspi"
}

// HostHardeningSummary résume la collection pour inspect.
func HostHardeningSummary(hs []HostHardening) string {
	n := map[string]int{}
	for _, h := range hs {
		n[h.Role]++
	}
	return fmt.Sprintf("%d contrôleur(s) de domaine, %d serveur(s) membre(s), %d poste(s) de travail",
		n[RoleDC], n[RoleServer], n[RoleWorkstation])
}
