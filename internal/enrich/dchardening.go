// internal/enrich/dchardening.go
//
// Durcissement des contrôleurs de domaine : collection dc_hardening, un objet
// par DC actif.
//
// Chaque paramètre est pris, par ordre de confiance :
//
//  1. dans le registre du DC (source rpc_dc_registry) : la valeur réelle ; une
//     valeur absente signifie « non configuré » et vaut le défaut de Windows ;
//  2. sinon, dans les GPO qui s'appliquent au DC (GptTmpl.inf, source
//     smb_gpo_content) : la GPO de plus forte priorité qui définit le
//     paramètre l'emporte (lien appliqué le plus haut, sinon conteneur le plus
//     proche du DC). Deux GPO liées au même conteneur qui divergent : la
//     valeur la moins sûre est retenue et l'origine le signale (l'ordre des
//     liens n'est pas évalué) ;
//  3. sinon, le défaut de Windows Server (jusqu'à 2022).
//
// Défauts retenus : LDAPServerIntegrity 1 (signature négociée, non exigée),
// LdapEnforceChannelBinding 0 (jamais), LmCompatibilityLevel 3 (un DC accepte
// encore NTLMv1 en dessous de 5), RequireSecuritySignature 0, Spouleur en
// démarrage automatique (2). La Default Domain Controllers Policy exige
// d'origine la signature SMB : elle est lue comme toute GPO.
package enrich

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// Valeurs par défaut de Windows Server quand un paramètre n'est pas configuré.
const (
	defaultLDAPIntegrity = 1
	defaultLDAPCBT       = 0
	defaultLmCompat      = 3
	defaultSMBRequire    = 0
	defaultSpoolerStart  = 2
	// Blindage Kerberos : stratégie non configurée = non pris en charge.
	defaultKDCArmorEnable = 0
	defaultKDCArmorLevel  = 0
)

// DCHardening est le durcissement effectif d'un contrôleur de domaine.
type DCHardening struct {
	Name        string `json:"name" expr:"name"`
	DNSHostName string `json:"dnsHostName" expr:"dnsHostName"`
	// RegistryRead : registre du DC lu (sinon valeurs déduites des GPO).
	RegistryRead  bool   `json:"registryRead" expr:"registryRead"`
	RegistryError string `json:"registryError" expr:"registryError"`

	// Signature LDAP : 0 aucune, 1 négociée, 2 exigée.
	// Niveau de correctifs (v3.5, voir patchlevel.go).
	PatchStatus    string   `json:"patchStatus" expr:"patchStatus"`
	PatchReason    string   `json:"patchReason" expr:"patchReason"`
	PatchRequired  string   `json:"patchRequired" expr:"patchRequired"`
	PatchTableDate string   `json:"patchTableDate" expr:"patchTableDate"`
	MissingCVEs    []string `json:"missingCves" expr:"missingCves"`

	LDAPSigning         int    `json:"ldapSigning" expr:"ldapSigning"`
	LDAPSigningOrigin   string `json:"ldapSigningOrigin" expr:"ldapSigningOrigin"`
	LDAPSigningRequired bool   `json:"ldapSigningRequired" expr:"ldapSigningRequired"`
	// Liaison de canal LDAP (EPA) : 0 jamais, 1 si pris en charge, 2 toujours.
	ChannelBinding       int    `json:"channelBinding" expr:"channelBinding"`
	ChannelBindingOrigin string `json:"channelBindingOrigin" expr:"channelBindingOrigin"`
	ChannelBindingAlways bool   `json:"channelBindingAlways" expr:"channelBindingAlways"`
	// LmCompatibilityLevel : NTLMv1Accepted sous 5, LMAccepted sous 4.
	LmCompatibilityLevel  int    `json:"lmCompatibilityLevel" expr:"lmCompatibilityLevel"`
	LmCompatibilityOrigin string `json:"lmCompatibilityOrigin" expr:"lmCompatibilityOrigin"`
	NTLMv1Accepted        bool   `json:"ntlmv1Accepted" expr:"ntlmv1Accepted"`
	LMAccepted            bool   `json:"lmAccepted" expr:"lmAccepted"`
	// Signature SMB exigée par le serveur.
	SMBSigningRequired bool   `json:"smbSigningRequired" expr:"smbSigningRequired"`
	SMBSigningOrigin   string `json:"smbSigningOrigin" expr:"smbSigningOrigin"`
	// Chiffrement SMB du serveur (v1.9) : SMBEncryptionRequired si
	// EncryptData = 1 et RejectUnencryptedAccess ≠ 0 ; SMBEncryptionLabel
	// décrit l'état et l'origine des valeurs.
	SMBEncryptData        int    `json:"smbEncryptData" expr:"smbEncryptData"`
	SMBRejectUnencrypted  int    `json:"smbRejectUnencrypted" expr:"smbRejectUnencrypted"`
	SMBEncryptionRequired bool   `json:"smbEncryptionRequired" expr:"smbEncryptionRequired"`
	SMBEncryptionLabel    string `json:"smbEncryptionLabel" expr:"smbEncryptionLabel"`
	SMBEncryptionOrigin   string `json:"smbEncryptionOrigin" expr:"smbEncryptionOrigin"`
	// Chiffrement exigé par le client SMB du DC (v1.9) : réglage pris en
	// charge à partir du build 26100 (Windows Server 2025) ; build inconnu
	// ou antérieur = non pris en charge.
	SMBClientEncryptionSupported bool   `json:"smbClientEncryptionSupported" expr:"smbClientEncryptionSupported"`
	SMBClientEncryptionRequired  bool   `json:"smbClientEncryptionRequired" expr:"smbClientEncryptionRequired"`
	SMBClientEncryptionOrigin    string `json:"smbClientEncryptionOrigin" expr:"smbClientEncryptionOrigin"`
	// Spouleur : type de démarrage (2 auto, 3 manuel, 4 désactivé), état
	// (running, stopped ou unknown) ; SpoolerActive : en cours d'exécution, en
	// démarrage automatique, ou état inconnu et non désactivé.
	SpoolerStart       int    `json:"spoolerStart" expr:"spoolerStart"`
	SpoolerStartLabel  string `json:"spoolerStartLabel" expr:"spoolerStartLabel"`
	SpoolerStartOrigin string `json:"spoolerStartOrigin" expr:"spoolerStartOrigin"`
	SpoolerState       string `json:"spoolerState" expr:"spoolerState"`
	SpoolerActive      bool   `json:"spoolerActive" expr:"spoolerActive"`
	// Blindage Kerberos (FAST) et revendications côté KDC : niveau effectif
	// 0 non pris en charge, 1 pris en charge, 2 toujours fournir les
	// revendications, 3 refuser les demandes non blindées ; 0 si la stratégie
	// est désactivée (EnableCbacAndArmor ≠ 1).
	KDCArmorLevel     int    `json:"kdcArmorLevel" expr:"kdcArmorLevel"`
	KDCArmorLabel     string `json:"kdcArmorLabel" expr:"kdcArmorLabel"`
	KDCArmorOrigin    string `json:"kdcArmorOrigin" expr:"kdcArmorOrigin"`
	KDCArmorSupported bool   `json:"kdcArmorSupported" expr:"kdcArmorSupported"`
	// Version de Windows : build (et révision si le registre est lu).
	WindowsBuild   int    `json:"windowsBuild" expr:"windowsBuild"`
	WindowsVersion string `json:"windowsVersion" expr:"windowsVersion"`
	// Mappage fort des certificats (KB5014754) : enforced, compatibility,
	// disabled ou unknown, et l'explication.
	StrongMapping         string `json:"strongMapping" expr:"strongMapping"`
	StrongMappingReason   string `json:"strongMappingReason" expr:"strongMappingReason"`
	StrongMappingEnforced bool   `json:"strongMappingEnforced" expr:"strongMappingEnforced"`
	// Schannel CertificateMappingMethods ; SchannelUPNMapping : bit 0x4 (ESC10).
	SchannelMapping       int    `json:"schannelMapping" expr:"schannelMapping"`
	SchannelMappingLabel  string `json:"schannelMappingLabel" expr:"schannelMappingLabel"`
	SchannelMappingOrigin string `json:"schannelMappingOrigin" expr:"schannelMappingOrigin"`
	SchannelUPNMapping    bool   `json:"schannelUpnMapping" expr:"schannelUpnMapping"`
	// Interfaces RPC de coercition (source rpc_coercion) : CoercionProbed
	// si le DC a été testé ; CoercionExposed liste « MS-EFSR (\pipe\lsarpc) »
	// pour chaque liaison acceptée ; CoercionUntested : liaisons en erreur.
	CoercionProbed   bool     `json:"coercionProbed" expr:"coercionProbed"`
	CoercionExposed  []string `json:"coercionExposed" expr:"coercionExposed"`
	CoercionUntested []string `json:"coercionUntested" expr:"coercionUntested"`
	// CoercionFiltered : liaisons acceptées mais couvertes par un filtre RPC
	// persistant (« … : bloquée par filtre RPC » ou « … : réservée par filtre
	// RPC »), non comptées dans CoercionExposed. CoercionFiltersUnknown : le
	// registre n'a pas permis de lire les filtres (les liaisons acceptées
	// restent alors exposées).
	CoercionFiltered       []string `json:"coercionFiltered" expr:"coercionFiltered"`
	CoercionFiltersUnknown bool     `json:"coercionFiltersUnknown" expr:"coercionFiltersUnknown"`
}

// Effet d'un ensemble de filtres RPC sur une interface.
const (
	rpcFilterNone     = ""
	rpcFilterBlocked  = "bloquée par filtre RPC"
	rpcFilterRestrict = "réservée par filtre RPC"
)

// rpcFilterEffect évalue les filtres persistants qui visent l'interface uuid.
// Un blocage sans condition sur le jeton la ferme à tous ; avec une
// autorisation (ou un blocage) conditionnée par le jeton de l'appelant, elle
// reste ouverte à certains comptes seulement (« réservée »). Une autorisation
// sans condition annule le blocage (poids des filtres non évalué : prudent).
func rpcFilterEffect(filters []model.RPCFilter, uuid string) string {
	uuid = strings.ToLower(uuid)
	blockAll, permitAll, scoped := false, false, false
	for _, f := range filters {
		hit := false
		for _, i := range f.Interfaces {
			if strings.EqualFold(i, uuid) {
				hit = true
			}
		}
		if !hit {
			continue
		}
		switch {
		case f.Action == model.RPCFilterBlock && !f.UserToken:
			blockAll = true
		case f.Action == model.RPCFilterPermit && !f.UserToken:
			permitAll = true
		default:
			scoped = true
		}
	}
	switch {
	case !blockAll || permitAll:
		return rpcFilterNone
	case scoped:
		return rpcFilterRestrict
	}
	return rpcFilterBlocked
}

// kdcArmorLabel nomme un niveau CbacAndArmorLevel.
func kdcArmorLabel(v int) string {
	switch v {
	case 0:
		return "non pris en charge"
	case 1:
		return "pris en charge"
	case 2:
		return "toujours fournir les revendications"
	case 3:
		return "refuser les demandes non blindées"
	}
	return fmt.Sprintf("niveau %d", v)
}

// appliedGPO est une GPO qui s'applique à un ordinateur, avec sa priorité
// (plus grand = l'emporte) ; même priorité = liée au même conteneur.
type appliedGPO struct {
	gpo  *model.GPO
	rank int
}

// gposAppliedTo renvoie les GPO dont la partie ordinateur s'applique à dn :
// liens non désactivés, blocage d'héritage respecté sauf lien appliqué.
// Priorité : un lien appliqué l'emporte sur tout lien non appliqué, et entre
// liens appliqués le conteneur le plus haut l'emporte ; entre liens non
// appliqués, le conteneur le plus proche de l'objet l'emporte.
func gposAppliedTo(cs *model.Containers, domainDN, dn string) []appliedGPO {
	links := map[string][]model.GPOLink{}
	blocks := map[string]bool{}
	for _, c := range cs.Items {
		k := strings.ToLower(c.DN)
		links[k] = model.ParseGPLink(c.GPLink)
		blocks[k] = c.BlocksInheritance()
	}
	byDN := map[string]*model.GPO{}
	for i := range cs.GPOs {
		byDN[strings.ToLower(cs.GPOs[i].DN)] = &cs.GPOs[i]
	}
	// Conteneurs de l'objet vers la racine du domaine.
	var chain []string
	dom := strings.ToLower(domainDN)
	for cur := parentDN(dn); cur != ""; cur = parentDN(cur) {
		chain = append(chain, strings.ToLower(cur))
		if strings.ToLower(cur) == dom {
			break
		}
	}
	const enforcedBase = 1 << 16
	var out []appliedGPO
	seen := map[string]bool{}
	blocked := false
	for i, key := range chain {
		depth := len(chain) - 1 - i // racine = 0
		for _, l := range links[key] {
			lk := strings.ToLower(l.DN)
			g := byDN[lk]
			if g == nil || l.Disabled || (blocked && !l.Enforced) || seen[lk] || g.Flags&model.GPOFlagComputerDisabled != 0 {
				continue
			}
			seen[lk] = true
			rank := depth
			if l.Enforced {
				rank = enforcedBase - depth
			}
			out = append(out, appliedGPO{gpo: g, rank: rank})
		}
		if blocks[key] {
			blocked = true
		}
	}
	return out
}

// setting est la valeur retenue d'un paramètre et son origine.
type setting struct {
	value  int
	origin string
}

func gpoLabel(g *model.GPO) string {
	if g.DisplayName != "" {
		return g.DisplayName
	}
	return g.Name
}

// fromGPOs cherche un paramètre dans les GPO appliquées. get renvoie la
// valeur définie par une GPO ; lessSecure(a, b) dit si a est moins sûre que b.
func fromGPOs(gpos []appliedGPO, get func(*model.GPOContent) (int, bool), lessSecure func(a, b int) bool) (setting, bool) {
	best, found, conflict := setting{}, false, false
	bestRank := 0
	for _, a := range gpos {
		if a.gpo.Content == nil {
			continue
		}
		v, ok := get(a.gpo.Content)
		if !ok {
			continue
		}
		switch {
		case !found || a.rank > bestRank:
			best, bestRank, found, conflict = setting{v, "GPO « " + gpoLabel(a.gpo) + " »"}, a.rank, true, false
		case a.rank == bestRank && v != best.value:
			conflict = true
			if lessSecure(v, best.value) {
				best = setting{v, "GPO « " + gpoLabel(a.gpo) + " »"}
			}
		}
	}
	if conflict {
		best.origin += " (GPO concurrentes au même niveau : valeur la moins sûre retenue)"
	}
	return best, found
}

// registryValue lit dans une GPO la valeur DWORD path\name (casse ignorée).
// Les valeurs sont rangées de celle qui l'emporte à celle qui cède ; une
// préférence soumise à un ciblage non évalué est écartée.
func registryValue(path, name string) func(*model.GPOContent) (int, bool) {
	want := strings.ToLower(path + `\` + name)
	return func(c *model.GPOContent) (int, bool) {
		for _, rv := range c.RegistryValues {
			if strings.ToLower(rv.Key) != want || rv.Type != 4 || rv.Filtered {
				continue
			}
			if v, err := strconv.Atoi(strings.TrimSpace(rv.Value)); err == nil {
				return v, true
			}
		}
		return 0, false
	}
}

func serviceStart(name string) func(*model.GPOContent) (int, bool) {
	return func(c *model.GPOContent) (int, bool) {
		for _, s := range c.Services {
			if strings.EqualFold(s.Name, name) {
				return s.Start, true
			}
		}
		return 0, false
	}
}

func lower(a, b int) bool { return a < b }

// resolveSetting applique l'ordre registre > GPO > défaut.
func resolveSetting(reg *model.DCRegistry, regVal func(*model.DCRegistry) *uint32, gpos []appliedGPO,
	get func(*model.GPOContent) (int, bool), lessSecure func(a, b int) bool, def int) setting {
	if reg != nil && reg.Error == "" {
		if v := regVal(reg); v != nil {
			return setting{int(*v), "registre du DC"}
		}
		return setting{def, "registre du DC (non configuré : défaut de Windows)"}
	}
	if s, ok := fromGPOs(gpos, get, lessSecure); ok {
		return s
	}
	return setting{def, "défaut de Windows (registre non lu, aucune GPO ne le configure)"}
}

func startLabel(v int) string {
	switch v {
	case 2:
		return "automatique"
	case 3:
		return "manuel"
	case 4:
		return "désactivé"
	}
	return fmt.Sprintf("type %d", v)
}

// enrichDCHardening construit la collection dc_hardening.
func enrichDCHardening(snap *model.Snapshot, computers []Computer, patches *PatchTable) []DCHardening {
	out := []DCHardening{}
	regs := map[string]*model.DCRegistry{}
	for i := range snap.DCRegistry {
		r := &snap.DCRegistry[i]
		regs[strings.ToLower(r.Account)] = r
	}
	probes := map[string]*model.RPCProbe{}
	for i := range snap.RPCProbes {
		probes[strings.ToLower(snap.RPCProbes[i].Account)] = &snap.RPCProbes[i]
	}
	osVersions := map[string]string{}
	for _, c := range snap.Computers {
		osVersions[strings.ToLower(c.SAMAccountName)] = c.OperatingSystemVersion
	}
	for _, c := range computers {
		if !c.DomainController || !c.Enabled {
			continue
		}
		var gpos []appliedGPO
		if snap.Containers != nil {
			gpos = gposAppliedTo(snap.Containers, snap.Domain.DN, c.DistinguishedName)
		}
		reg := regs[strings.ToLower(c.SAMAccountName)]
		h := DCHardening{Name: c.SAMAccountName, DNSHostName: c.DNSHostName, SpoolerState: "unknown"}
		if reg != nil {
			h.RegistryRead = reg.Error == ""
			h.RegistryError = reg.Error
		}
		ldap := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.LDAPServerIntegrity }, gpos,
			registryValue(model.RegNTDSParameters, model.ValLDAPIntegrity), lower, defaultLDAPIntegrity)
		h.LDAPSigning, h.LDAPSigningOrigin, h.LDAPSigningRequired = ldap.value, ldap.origin, ldap.value >= 2
		cbt := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.LdapEnforceChannelBinding }, gpos,
			registryValue(model.RegNTDSParameters, model.ValLDAPCBT), lower, defaultLDAPCBT)
		h.ChannelBinding, h.ChannelBindingOrigin, h.ChannelBindingAlways = cbt.value, cbt.origin, cbt.value >= 2
		lm := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.LmCompatibilityLevel }, gpos,
			registryValue(model.RegLsa, model.ValLmCompat), lower, defaultLmCompat)
		h.LmCompatibilityLevel, h.LmCompatibilityOrigin = lm.value, lm.origin
		h.NTLMv1Accepted, h.LMAccepted = lm.value < 5, lm.value < 4
		smb := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.SMBRequireSignature }, gpos,
			registryValue(model.RegLanManServer, model.ValSMBRequireSign), lower, defaultSMBRequire)
		h.SMBSigningRequired, h.SMBSigningOrigin = smb.value != 0, smb.origin
		// Spouleur : 4 (désactivé) est le plus sûr ; un type inconnu compte comme actif.
		spoolSecure := func(v int) int {
			if v == 4 {
				return 1
			}
			return 0
		}
		sp := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.SpoolerStart }, gpos,
			serviceStart(model.SpoolerService), func(a, b int) bool { return spoolSecure(a) < spoolSecure(b) }, defaultSpoolerStart)
		if reg != nil && reg.Error == "" && reg.SpoolerStart == nil {
			sp = setting{4, "registre du DC (service absent)"}
		}
		h.SpoolerStart, h.SpoolerStartLabel, h.SpoolerStartOrigin = sp.value, startLabel(sp.value), sp.origin
		if reg != nil && reg.Error == "" && reg.SpoolerState != "" {
			h.SpoolerState = reg.SpoolerState
		}
		h.SpoolerActive = h.SpoolerState == model.SpoolerStateRunning || h.SpoolerStart == 2 ||
			(h.SpoolerState == "unknown" && h.SpoolerStart != 4)
		// Blindage Kerberos : la stratégie active (EnableCbacAndArmor = 1)
		// porte le niveau ; activée sans niveau lisible = « pris en charge ».
		armorOn := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.KDCEnableCbacAndArmor }, gpos,
			registryValue(model.RegKDCPolicy, model.ValEnableCbacAndArmor), lower, defaultKDCArmorEnable)
		if armorOn.value == 1 {
			lvl := resolveSetting(reg, func(r *model.DCRegistry) *uint32 { return r.KDCCbacAndArmorLevel }, gpos,
				registryValue(model.RegKDCPolicy, model.ValCbacAndArmorLevel), lower, 1)
			h.KDCArmorLevel, h.KDCArmorOrigin = lvl.value, lvl.origin
		} else {
			h.KDCArmorLevel, h.KDCArmorOrigin = 0, armorOn.origin
		}
		h.KDCArmorLabel, h.KDCArmorSupported = kdcArmorLabel(h.KDCArmorLevel), h.KDCArmorLevel >= 1
		applyCertMapping(&h, reg, gpos, osVersions[strings.ToLower(c.SAMAccountName)])
		var ubr *uint32
		if reg != nil {
			ubr = reg.UBR
		}
		applyPatchLevel(&h, ubr, patches, snap.Meta.StartedAt)
		applySMBEncryption(&h, reg, gpos)
		h.CoercionExposed, h.CoercionUntested, h.CoercionFiltered = []string{}, []string{}, []string{}
		if p := probes[strings.ToLower(c.SAMAccountName)]; p != nil {
			h.CoercionProbed = true
			filtersRead := reg != nil && reg.Error == "" && reg.RPCFiltersRead
			h.CoercionFiltersUnknown = !filtersRead
			for _, i := range p.Interfaces {
				label := i.Protocol + ` (\pipe\` + i.Pipe + ")"
				switch i.Status {
				case model.RPCProbeExposed:
					// Le filtre RPC bloque l'appel de méthode, pas la liaison :
					// une liaison acceptée ne suffit donc pas à conclure.
					if filtersRead {
						if eff := rpcFilterEffect(reg.RPCFilters, i.UUID); eff != rpcFilterNone {
							h.CoercionFiltered = append(h.CoercionFiltered, label+" : "+eff)
							continue
						}
					}
					h.CoercionExposed = append(h.CoercionExposed, label)
				case model.RPCProbeError:
					h.CoercionUntested = append(h.CoercionUntested, label+" : "+i.Detail)
				}
			}
		}
		out = append(out, h)
	}
	return out
}

// dcHardeningUnavailable explique pourquoi dc_hardening ne peut pas être
// évaluée (ni registre des DC ni contenu des GPO), ou renvoie "".
func dcHardeningUnavailable(snap *model.Snapshot) string {
	if snap.Meta.HasSource(model.SourceRPCDCRegistry) || snap.Meta.HasSource(model.SourceSMBGPOContent) {
		return ""
	}
	return "ni le registre des contrôleurs de domaine (rpc_dc_registry) ni le contenu des GPO (smb_gpo_content) n'ont été collectés : relancer la collecte sous Windows avec --auth sspi"
}
