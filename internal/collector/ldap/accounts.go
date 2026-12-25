// internal/collector/ldap/accounts.go
//
// Collecte des comptes utilisateur (y compris comptes de service gérés) et des
// comptes ordinateur de la partition du domaine.
//
// Filtres : objectCategory distingue sans ambiguïté les personnes des
// ordinateurs (un compte ordinateur a aussi la classe « user »). Les gMSA, sMSA
// et dMSA ont la classe « computer » mais leur propre objectCategory : ils sont
// rangés avec les utilisateurs, car ce sont des comptes de service.
package ldap

import (
	"context"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	filterUsers = "(|(&(objectCategory=person)(objectClass=user))" +
		"(objectClass=msDS-GroupManagedServiceAccount)" +
		"(objectClass=msDS-ManagedServiceAccount)" +
		"(objectClass=msDS-DelegatedManagedServiceAccount))"
	filterComputers = "(objectCategory=computer)"
)

var principalAttributes = []string{
	"objectGUID", "objectSid", "sIDHistory", "name", "objectClass", "whenCreated", "whenChanged",
	"sAMAccountName", "description", "adminCount", "memberOf",
}

var accountAttributes = []string{
	"userAccountControl", "servicePrincipalName", "primaryGroupID",
	"pwdLastSet", "lastLogonTimestamp", "accountExpires",
	"msDS-SupportedEncryptionTypes", "msDS-AllowedToDelegateTo",
	"msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-KeyCredentialLink",
	"msDS-AssignedAuthNPolicySilo", "msDS-AssignedAuthNPolicy", "msDS-KeyVersionNumber",
	"altSecurityIdentities",
}

func attributeList(groups ...[]string) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// appendMemberOf est commun à tous les principaux (memberOf peut être à plage).
func appendMemberOf(p *model.Principal, attr string) func([]string) {
	if !strings.EqualFold(attr, "memberOf") {
		return nil
	}
	return func(v []string) { p.MemberOf = append(p.MemberOf, v...) }
}

// appendAltSecID complète altSecurityIdentities quand il est à plage.
func appendAltSecID(a *model.Account, attr string) func([]string) {
	if !strings.EqualFold(attr, "altSecurityIdentities") {
		return nil
	}
	return func(v []string) { a.AltSecurityIdentities = append(a.AltSecurityIdentities, v...) }
}

// CollectUsers lit les comptes utilisateur et de service gérés.
func (c *Conn) CollectUsers(ctx context.Context, rd *RootDSE, opts CollectOptions) ([]model.User, []string, error) {
	col := collection[model.User]{
		name:   "utilisateurs",
		baseDN: rd.DefaultNamingContext,
		filter: filterUsers,
		attrs:  attributeList(principalAttributes, accountAttributes, []string{"userPrincipalName", "displayName", "msDS-GroupMSAMembership", "msDS-ManagedAccountPrecededByLink"}),
		convert: func(r *attrReader) model.User {
			u := model.User{
				Principal:         r.principal(),
				Account:           r.account(),
				UserPrincipalName: r.str("userPrincipalName"),
				DisplayName:       r.str("displayName"),
			}
			switch {
			case r.hasClass("msDS-GroupManagedServiceAccount"):
				u.ManagedServiceAccount = "gmsa"
			case r.hasClass("msDS-DelegatedManagedServiceAccount"):
				u.ManagedServiceAccount = "dmsa"
			case r.hasClass("msDS-ManagedServiceAccount"):
				u.ManagedServiceAccount = "smsa"
			}
			// Lecteurs du mot de passe géré (gMSA, dMSA) : descripteur brut,
			// décodé par internal/enrich. Le mot de passe n'est jamais demandé.
			if u.ManagedServiceAccount == "gmsa" || u.ManagedServiceAccount == "dmsa" {
				u.GroupMSAMembership = r.raw("msDS-GroupMSAMembership")
			}
			if u.ManagedServiceAccount == "dmsa" {
				u.PrecededByDN = r.str("msDS-ManagedAccountPrecededByLink")
			}
			return u
		},
		ranged: func(u *model.User, attr string) func([]string) {
			if f := appendAltSecID(&u.Account, attr); f != nil {
				return f
			}
			return appendMemberOf(&u.Principal, attr)
		},
	}
	return col.run(ctx, c, opts)
}

// CollectComputers lit les comptes ordinateur (postes, serveurs, DC).
func (c *Conn) CollectComputers(ctx context.Context, rd *RootDSE, opts CollectOptions) ([]model.Computer, []string, error) {
	col := collection[model.Computer]{
		name:   "ordinateurs",
		baseDN: rd.DefaultNamingContext,
		filter: filterComputers,
		attrs: attributeList(principalAttributes, accountAttributes, []string{
			"dNSHostName", "operatingSystem", "operatingSystemVersion",
			"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
		}),
		convert: func(r *attrReader) model.Computer {
			comp := model.Computer{
				Principal:              r.principal(),
				Account:                r.account(),
				DNSHostName:            strings.ToLower(r.str("dNSHostName")),
				OperatingSystem:        r.str("operatingSystem"),
				OperatingSystemVersion: r.str("operatingSystemVersion"),
			}
			// Windows LAPS prime sur LAPS historique quand les deux sont présents.
			if t := r.fileTime("msLAPS-PasswordExpirationTime"); t != nil {
				comp.LAPSExpiration, comp.LAPSKind = t, "windows"
			} else if t := r.fileTime("ms-Mcs-AdmPwdExpirationTime"); t != nil {
				comp.LAPSExpiration, comp.LAPSKind = t, "legacy"
			}
			return comp
		},
		ranged: func(cp *model.Computer, attr string) func([]string) {
			if f := appendAltSecID(&cp.Account, attr); f != nil {
				return f
			}
			return appendMemberOf(&cp.Principal, attr)
		},
	}
	return col.run(ctx, c, opts)
}
