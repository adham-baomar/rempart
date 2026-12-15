// internal/model/pso.go
//
// Stratégies de mot de passe affinées (PSO, objets msDS-PasswordSettings du
// conteneur CN=Password Settings Container,CN=System). Attributs de
// [MS-ADTS] §3.1.1.5.2.10 et calcul de la PSO résultante de §3.1.1.4.5.36
// (msDS-ResultantPSO).
package model

import "time"

// SourceLDAPPSO : PSO lues avec tous leurs paramètres. Absente si une PSO au
// moins est illisible (droits insuffisants) : les règles PSO sont alors
// « non évaluées » plutôt que faussement conformes.
const SourceLDAPPSO = "ldap_pso"

// PasswordSettings est une PSO.
type PasswordSettings struct {
	Object
	// Readable : faux si msDS-PasswordSettingsPrecedence n'a pas pu être lu.
	// Par défaut, seuls les Admins du domaine lisent les paramètres d'une PSO.
	Readable           bool          `json:"readable"`
	Precedence         int           `json:"precedence"` // la plus petite l'emporte
	MinLength          int           `json:"min_length"`
	HistoryLength      int           `json:"history_length"`
	Complexity         bool          `json:"complexity"`
	Reversible         bool          `json:"reversible_encryption"`
	MaxAge             time.Duration `json:"max_age_ns"` // 0 = n'expire jamais
	MinAge             time.Duration `json:"min_age_ns"`
	LockoutThreshold   int           `json:"lockout_threshold"`
	LockoutDuration    time.Duration `json:"lockout_duration_ns"`
	LockoutObservation time.Duration `json:"lockout_observation_ns"`
	// AppliesTo : DN des utilisateurs et groupes visés (msDS-PSOAppliesTo).
	AppliesTo []string `json:"applies_to,omitempty"`
}
