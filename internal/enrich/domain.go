// internal/enrich/domain.go
//
// Domaine enrichi (collection domains) : paramètres portés par l'objet domaine
// lui-même, politique de mots de passe par défaut, quota de création de
// comptes ordinateurs et niveaux fonctionnels. Une seule entrée par snapshot ;
// la collection reste une liste pour accueillir plus tard les domaines
// approuvés de la forêt.
package enrich

import (
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Niveaux fonctionnels (msDS-Behavior-Version).
const (
	FunctionalLevel2003   = 2
	FunctionalLevel2008   = 3
	FunctionalLevel2008R2 = 4
	FunctionalLevel2012   = 5
	FunctionalLevel2016   = 7
	FunctionalLevel2025   = 10
)

// Domain est un domaine enrichi.
type Domain struct {
	Name        string `json:"name" expr:"name"` // nom DNS, utilisé comme nom d'objet
	NetBIOSName string `json:"netbiosName" expr:"netbiosName"`
	SID         string `json:"sid" expr:"sid"`
	Forest      string `json:"forest" expr:"forest"`

	DomainFunctionalLevel int    `json:"domainFunctionalLevel" expr:"domainFunctionalLevel"`
	ForestFunctionalLevel int    `json:"forestFunctionalLevel" expr:"forestFunctionalLevel"`
	FunctionalLevelLabel  string `json:"functionalLevelLabel" expr:"functionalLevelLabel"`

	MachineAccountQuota int `json:"machineAccountQuota" expr:"machineAccountQuota"`

	// Politique de mots de passe par défaut (hors PSO).
	MinPasswordLength    int  `json:"minPasswordLength" expr:"minPasswordLength"`
	PasswordHistory      int  `json:"passwordHistory" expr:"passwordHistory"`
	MaxPasswordAgeDays   int  `json:"maxPasswordAgeDays" expr:"maxPasswordAgeDays"` // 0 : n'expire jamais
	MinPasswordAgeDays   int  `json:"minPasswordAgeDays" expr:"minPasswordAgeDays"`
	Complexity           bool `json:"complexity" expr:"complexity"`
	ReversibleEncryption bool `json:"reversibleEncryption" expr:"reversibleEncryption"`
	LockoutThreshold     int  `json:"lockoutThreshold" expr:"lockoutThreshold"` // 0 : jamais verrouillé
	LockoutDurationMin   int  `json:"lockoutDurationMinutes" expr:"lockoutDurationMinutes"`

	// Stratégie Kerberos du domaine (GptTmpl.inf [Kerberos Policy] des GPO
	// liées à la racine du domaine, sinon défauts de Windows : 10 h, 7 j,
	// 600 min). 0 = illimité.
	MaxTicketAgeHours    int    `json:"maxTicketAgeHours" expr:"maxTicketAgeHours"`
	MaxRenewAgeDays      int    `json:"maxRenewAgeDays" expr:"maxRenewAgeDays"`
	MaxServiceAgeMinutes int    `json:"maxServiceAgeMinutes" expr:"maxServiceAgeMinutes"`
	KerberosPolicyOrigin string `json:"kerberosPolicyOrigin" expr:"kerberosPolicyOrigin"`

	// Corbeille Active Directory (v1.8) : RecycleBinKnown si la fonctionnalité
	// facultative a pu être lue ; RecycleBinAvailable si le niveau fonctionnel
	// de la forêt permet de l'activer (2008 R2 ou plus).
	RecycleBinKnown     bool `json:"recycleBinKnown" expr:"recycleBinKnown"`
	RecycleBinEnabled   bool `json:"recycleBinEnabled" expr:"recycleBinEnabled"`
	RecycleBinAvailable bool `json:"recycleBinAvailable" expr:"recycleBinAvailable"`
}

// Défauts de la stratégie Kerberos (Default Domain Policy).
const (
	defaultMaxTicketAgeHours    = 10
	defaultMaxRenewAgeDays      = 7
	defaultMaxServiceAgeMinutes = 600
)

// longerLifetime : a est moins sûre que b (0 = illimité, le pire).
func longerLifetime(a, b int) bool {
	if a == 0 || b == 0 {
		return a == 0 && b != 0
	}
	return a > b
}

// kerberosPolicy résout la stratégie Kerberos du domaine. Seules les GPO
// liées à la racine du domaine la définissent (comme les stratégies de
// comptes) ; entre elles, la règle de priorité de fromGPOs s'applique.
func kerberosPolicy(snap *model.Snapshot) (ticket, renew, service int, origin string) {
	ticket, renew, service = defaultMaxTicketAgeHours, defaultMaxRenewAgeDays, defaultMaxServiceAgeMinutes
	if !snap.Meta.HasSource(model.SourceSMBGPOContent) || snap.Containers == nil {
		return ticket, renew, service, "défaut de Windows (contenu des GPO non lu)"
	}
	gpos := gposAppliedTo(snap.Containers, snap.Domain.DN, "CN=Kerberos Policy,"+snap.Domain.DN)
	field := func(f func(*model.KerberosPolicy) *int) func(*model.GPOContent) (int, bool) {
		return func(c *model.GPOContent) (int, bool) {
			if c.KerberosPolicy == nil || f(c.KerberosPolicy) == nil {
				return 0, false
			}
			return *f(c.KerberosPolicy), true
		}
	}
	origin = "défaut de Windows (aucune GPO liée à la racine du domaine ne la définit)"
	for _, p := range []struct {
		dst *int
		get func(*model.KerberosPolicy) *int
	}{
		{&ticket, func(k *model.KerberosPolicy) *int { return k.MaxTicketAge }},
		{&renew, func(k *model.KerberosPolicy) *int { return k.MaxRenewAge }},
		{&service, func(k *model.KerberosPolicy) *int { return k.MaxServiceAge }},
	} {
		s, ok := fromGPOs(gpos, field(p.get), longerLifetime)
		if !ok {
			continue
		}
		if *p.dst = s.value; strings.HasPrefix(origin, "défaut") {
			origin = s.origin // GPO qui définit la première durée trouvée
		}
	}
	return ticket, renew, service, origin
}

func enrichDomain(snap *model.Snapshot) []Domain {
	dom := snap.Domain
	pp := dom.PasswordPolicy
	ticket, renew, service, origin := kerberosPolicy(snap)
	var rb *model.RecycleBinState
	if snap.Forest != nil {
		rb = snap.Forest.RecycleBin
	}
	return []Domain{{
		RecycleBinKnown: rb != nil, RecycleBinEnabled: rb != nil && rb.Enabled,
		RecycleBinAvailable: rb != nil && rb.Present && dom.ForestFunctionalLevel >= FunctionalLevel2008R2,
		MaxTicketAgeHours:   ticket, MaxRenewAgeDays: renew, MaxServiceAgeMinutes: service, KerberosPolicyOrigin: origin,
		Name: dom.DNSName, NetBIOSName: dom.NetBIOSName, SID: dom.SID.String(), Forest: dom.ForestDNSName,
		DomainFunctionalLevel: dom.DomainFunctionalLevel, ForestFunctionalLevel: dom.ForestFunctionalLevel,
		FunctionalLevelLabel: dom.FunctionalLevelLabel,
		MachineAccountQuota:  dom.MachineAccountQuota,
		MinPasswordLength:    pp.MinLength, PasswordHistory: pp.HistoryLength,
		MaxPasswordAgeDays: int(pp.MaxAge / (24 * time.Hour)), MinPasswordAgeDays: int(pp.MinAge / (24 * time.Hour)),
		Complexity: pp.Complexity(), ReversibleEncryption: pp.ReversibleEncryption(),
		LockoutThreshold: pp.LockoutThreshold, LockoutDurationMin: int(pp.LockoutDuration / time.Minute),
	}}
}
