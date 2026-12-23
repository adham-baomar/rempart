// internal/enrich/authn.go
//
// Stratégies et silos d'authentification appliqués à chaque compte
// utilisateur (source ldap_authn), selon [MS-KILE] :
//
//   - §3.3.5.4 : un compte appartient à un silo s'il y est assigné
//     (msDS-AssignedAuthNPolicySilo) ET listé dans msDS-AuthNPolicySiloMembers ;
//   - §3.3.5.5 : s'il appartient à un silo, la stratégie est celle du silo pour
//     son type de compte (msDS-UserAuthNPolicy, msDS-ServiceAuthNPolicy pour un
//     compte de service géré) ; sinon, la stratégie assignée directement
//     (msDS-AssignedAuthNPolicy), s'il y en a une.
//
// Durée de vie effective du TGT : celle de la stratégie si elle est appliquée
// et la définit, sinon 4 heures pour un membre de Protected Users (niveau
// fonctionnel 2012 R2 et plus), sinon MaxTicketAge de la stratégie Kerberos du
// domaine.
package enrich

import (
	"fmt"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// protectedUsersTGTMinutes : TGT non renouvelable de 4 heures imposé aux
// membres de Protected Users.
const protectedUsersTGTMinutes = 240

// UserAuthN : silo, stratégie d'authentification et durée de vie du TGT d'un
// compte. Vide si la source ldap_authn manque.
type UserAuthN struct {
	// AuthnPolicySilo : nom du silo assigné (même si le compte n'y est pas
	// autorisé) ; AuthnSiloMember : compte listé dans les membres du silo.
	AuthnPolicySilo string `json:"authnPolicySilo" expr:"authnPolicySilo"`
	AuthnSiloMember bool   `json:"authnSiloMember" expr:"authnSiloMember"`
	// AuthnSiloEnforced : le compte appartient au silo et le silo est appliqué.
	AuthnSiloEnforced bool `json:"authnSiloEnforced" expr:"authnSiloEnforced"`
	// AuthnPolicy : nom de la stratégie effective ; AuthnPolicyEnforced : elle
	// est appliquée (non en audit) ; AuthnPolicyRestrictsFrom : elle porte une
	// condition sur la machine d'où le TGT peut être demandé.
	AuthnPolicy              string `json:"authnPolicy" expr:"authnPolicy"`
	AuthnPolicyEnforced      bool   `json:"authnPolicyEnforced" expr:"authnPolicyEnforced"`
	AuthnPolicyRestrictsFrom bool   `json:"authnPolicyRestrictsFrom" expr:"authnPolicyRestrictsFrom"`
	// TGTLifetimeMinutes : durée de vie effective du TGT (0 = illimitée) et
	// son origine.
	TGTLifetimeMinutes int    `json:"tgtLifetimeMinutes" expr:"tgtLifetimeMinutes"`
	TGTLifetimeOrigin  string `json:"tgtLifetimeOrigin" expr:"tgtLifetimeOrigin"`
}

// applyAuthN renseigne UserAuthN sur chaque utilisateur.
func applyAuthN(snap *model.Snapshot, users []User, domains []Domain) {
	if snap.AuthN == nil || !snap.Meta.HasSource(model.SourceLDAPAuthN) {
		return
	}
	policies := map[string]*model.AuthNPolicy{}
	for i := range snap.AuthN.Policies {
		policies[strings.ToLower(snap.AuthN.Policies[i].DN)] = &snap.AuthN.Policies[i]
	}
	silos := map[string]*model.AuthNPolicySilo{}
	members := map[string]map[string]bool{}
	for i := range snap.AuthN.Silos {
		s := &snap.AuthN.Silos[i]
		k := strings.ToLower(s.DN)
		silos[k] = s
		members[k] = map[string]bool{}
		for _, m := range s.Members {
			members[k][strings.ToLower(m)] = true
		}
	}
	assigned := map[string]model.Account{}
	for _, u := range snap.Users {
		assigned[strings.ToLower(u.DN)] = u.Account
	}
	domainTicket, domainOrigin := defaultMaxTicketAgeHours*60, "stratégie Kerberos du domaine (défaut de Windows)"
	if len(domains) > 0 {
		domainTicket = domains[0].MaxTicketAgeHours * 60
		domainOrigin = "stratégie Kerberos du domaine (" + domains[0].KerberosPolicyOrigin + ")"
	}
	protectedUsersApply := snap.Domain.DomainFunctionalLevel >= 6 // 2012 R2

	for i := range users {
		u := &users[i]
		a := assigned[strings.ToLower(u.DistinguishedName)]
		var policy *model.AuthNPolicy
		if a.AssignedAuthNPolicySilo != "" {
			k := strings.ToLower(a.AssignedAuthNPolicySilo)
			if s := silos[k]; s != nil {
				u.AuthnPolicySilo = s.Name
				u.AuthnSiloMember = members[k][strings.ToLower(u.DistinguishedName)]
				u.AuthnSiloEnforced = u.AuthnSiloMember && s.Enforced
				if u.AuthnSiloMember {
					pdn := s.UserPolicy
					if u.IsManagedServiceAccount {
						pdn = s.ServicePolicy
					}
					policy = policies[strings.ToLower(pdn)]
				}
			} else {
				u.AuthnPolicySilo = rdnValue(a.AssignedAuthNPolicySilo)
			}
		}
		if !u.AuthnSiloMember && a.AssignedAuthNPolicy != "" {
			policy = policies[strings.ToLower(a.AssignedAuthNPolicy)]
		}
		var lifetime int
		if policy != nil {
			u.AuthnPolicy, u.AuthnPolicyEnforced = policy.Name, policy.Enforced
			tgt, from := policy.UserTGTLifetime, policy.UserAllowedFrom
			if u.IsManagedServiceAccount {
				tgt, from = policy.ServiceTGTLifetime, policy.ServiceAllowedFrom
			}
			u.AuthnPolicyRestrictsFrom = from
			if policy.Enforced {
				lifetime = int(tgt.Minutes())
			}
		}
		switch {
		case lifetime > 0:
			u.TGTLifetimeMinutes, u.TGTLifetimeOrigin = lifetime, fmt.Sprintf("stratégie « %s »", policy.Name)
		case u.ProtectedUsers && protectedUsersApply:
			u.TGTLifetimeMinutes, u.TGTLifetimeOrigin = protectedUsersTGTMinutes, "Protected Users"
		default:
			u.TGTLifetimeMinutes, u.TGTLifetimeOrigin = domainTicket, domainOrigin
		}
	}
}
