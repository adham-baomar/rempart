// internal/enrich/domain.go
//
// Domaine enrichi (collection domains) : paramètres portés par l'objet domaine
// lui-même, politique de mots de passe par défaut, quota de création de
// comptes ordinateurs et niveaux fonctionnels. Une seule entrée par snapshot ;
// la collection reste une liste pour accueillir plus tard les domaines
// approuvés de la forêt.
package enrich

import (
	"time"

	"github.com/adham75/rempart/internal/model"
)

// Niveaux fonctionnels (msDS-Behavior-Version).
const (
	FunctionalLevel2003 = 2
	FunctionalLevel2008 = 3
	FunctionalLevel2012 = 5
	FunctionalLevel2016 = 7
	FunctionalLevel2025 = 10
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
}

func enrichDomain(dom model.Domain) []Domain {
	pp := dom.PasswordPolicy
	return []Domain{{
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
