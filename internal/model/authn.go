// internal/model/authn.go
//
// Stratégies d'authentification et silos de stratégies d'authentification
// (niveau fonctionnel 2012 R2 et plus) : objets msDS-AuthNPolicy et
// msDS-AuthNPolicySilo de CN=AuthN Policy Configuration,CN=Services de la
// partition de configuration ([MS-ADTS] §6.1.1.2.6, [MS-KILE] §3.3.5.4 et
// §3.3.5.5). Ils permettent de restreindre l'émission du TGT d'un compte aux
// seules machines d'un tier et d'en borner la durée de vie.
package model

import "time"

// SourceLDAPAuthN : stratégies et silos d'authentification lus, avec les
// attributs msDS-AssignedAuthNPolicy et msDS-AssignedAuthNPolicySilo des
// comptes. Absente des snapshots antérieurs à la v1.8.
const SourceLDAPAuthN = "ldap_authn"

// AuthNPolicy est une stratégie d'authentification (msDS-AuthNPolicy). Seuls
// les paramètres des comptes utilisateur et de service sont conservés ; les
// conditions d'accès (descripteurs de sécurité conditionnels) sont réduites à
// leur présence.
type AuthNPolicy struct {
	Object
	// Enforced : msDS-AuthNPolicyEnforced ; faux = mode audit (les refus sont
	// seulement journalisés, la durée de vie du TGT n'est pas appliquée).
	Enforced bool `json:"enforced"`
	// UserTGTLifetime : msDS-UserTGTLifetime (unité 10^-7 s) ; 0 = non défini
	// (la stratégie Kerberos du domaine s'applique).
	UserTGTLifetime time.Duration `json:"user_tgt_lifetime_ns,omitempty"`
	// UserAllowedFrom : msDS-UserAllowedToAuthenticateFrom non vide
	// (condition sur la machine depuis laquelle le compte demande son TGT).
	UserAllowedFrom bool `json:"user_allowed_from,omitempty"`
	// UserAllowedTo : msDS-UserAllowedToAuthenticateTo non vide.
	UserAllowedTo bool `json:"user_allowed_to,omitempty"`
	// ServiceTGTLifetime et ServiceAllowedFrom : mêmes paramètres pour les
	// comptes de service gérés.
	ServiceTGTLifetime time.Duration `json:"service_tgt_lifetime_ns,omitempty"`
	ServiceAllowedFrom bool          `json:"service_allowed_from,omitempty"`
}

// AuthNPolicySilo est un silo de stratégies d'authentification.
type AuthNPolicySilo struct {
	Object
	// Enforced : msDS-AuthNPolicySiloEnforced ; faux = silo en mode audit.
	Enforced bool `json:"enforced"`
	// Members : msDS-AuthNPolicySiloMembers (DN des comptes autorisés dans le
	// silo). Un compte n'appartient au silo que s'il y est assigné ET listé.
	Members []string `json:"members,omitempty"`
	// UserPolicy, ServicePolicy, ComputerPolicy : DN des stratégies
	// (msDS-UserAuthNPolicy, msDS-ServiceAuthNPolicy, msDS-ComputerAuthNPolicy).
	UserPolicy     string `json:"user_policy,omitempty"`
	ServicePolicy  string `json:"service_policy,omitempty"`
	ComputerPolicy string `json:"computer_policy,omitempty"`
}

// AuthNConfig regroupe les stratégies et silos de la forêt.
type AuthNConfig struct {
	Policies []AuthNPolicy     `json:"policies"`
	Silos    []AuthNPolicySilo `json:"silos"`
}
