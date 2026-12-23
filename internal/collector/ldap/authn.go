// internal/collector/ldap/authn.go
//
// Stratégies d'authentification et silos (source ldap_authn) : objets
// msDS-AuthNPolicy et msDS-AuthNPolicySilo de
// CN=AuthN Policy Configuration,CN=Services,<configuration>. Lecture seule,
// sans nTSecurityDescriptor. Ces objets sont lisibles par tout utilisateur
// authentifié ; le conteneur n'existe qu'à partir du schéma 2012 R2.
package ldap

import (
	"context"
	"errors"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	filterAuthNPolicy = "(objectClass=msDS-AuthNPolicy)"
	filterAuthNSilo   = "(objectClass=msDS-AuthNPolicySilo)"
)

var authnPolicyAttributes = []string{
	"msDS-AuthNPolicyEnforced",
	"msDS-UserTGTLifetime", "msDS-UserAllowedToAuthenticateFrom", "msDS-UserAllowedToAuthenticateTo",
	"msDS-ServiceTGTLifetime", "msDS-ServiceAllowedToAuthenticateFrom",
}

var authnSiloAttributes = []string{
	"msDS-AuthNPolicySiloEnforced", "msDS-AuthNPolicySiloMembers",
	"msDS-UserAuthNPolicy", "msDS-ServiceAuthNPolicy", "msDS-ComputerAuthNPolicy",
}

// AuthNContainer renvoie le DN du conteneur des stratégies d'authentification.
func AuthNContainer(rd *RootDSE) string {
	return "CN=AuthN Policy Configuration,CN=Services," + rd.ConfigurationNamingContext
}

// CollectAuthN lit les stratégies et silos d'authentification de la forêt.
// Un conteneur absent (schéma antérieur à 2012 R2) donne des listes vides.
func (c *Conn) CollectAuthN(ctx context.Context, rd *RootDSE, opts CollectOptions) (*model.AuthNConfig, []string, error) {
	if rd.ConfigurationNamingContext == "" {
		return nil, nil, errors.New("RootDSE sans configurationNamingContext")
	}
	opts.SecurityDescriptors = false
	base := AuthNContainer(rd)
	policies, w, err := optional(collection[model.AuthNPolicy]{
		name: "stratégies d'authentification", baseDN: base, filter: filterAuthNPolicy,
		attrs:   attributeList(objectAttributes, authnPolicyAttributes),
		convert: convertAuthNPolicy,
	}.run(ctx, c, opts))
	if err != nil {
		return nil, w, err
	}
	silos, w2, err := optional(collection[model.AuthNPolicySilo]{
		name: "silos d'authentification", baseDN: base, filter: filterAuthNSilo,
		attrs:   attributeList(objectAttributes, authnSiloAttributes),
		convert: convertAuthNSilo,
		ranged: func(s *model.AuthNPolicySilo, attr string) func([]string) {
			if !strings.EqualFold(attr, "msDS-AuthNPolicySiloMembers") {
				return nil
			}
			return func(v []string) { s.Members = append(s.Members, v...) }
		},
	}.run(ctx, c, opts))
	w = append(w, w2...)
	if err != nil {
		return nil, w, err
	}
	out := &model.AuthNConfig{Policies: policies, Silos: silos}
	if out.Policies == nil {
		out.Policies = []model.AuthNPolicy{}
	}
	if out.Silos == nil {
		out.Silos = []model.AuthNPolicySilo{}
	}
	return out, w, nil
}

func convertAuthNPolicy(r *attrReader) model.AuthNPolicy {
	return model.AuthNPolicy{
		Object:             r.object(),
		Enforced:           r.boolv("msDS-AuthNPolicyEnforced"),
		UserTGTLifetime:    r.interval("msDS-UserTGTLifetime"),
		UserAllowedFrom:    r.count("msDS-UserAllowedToAuthenticateFrom") > 0,
		UserAllowedTo:      r.count("msDS-UserAllowedToAuthenticateTo") > 0,
		ServiceTGTLifetime: r.interval("msDS-ServiceTGTLifetime"),
		ServiceAllowedFrom: r.count("msDS-ServiceAllowedToAuthenticateFrom") > 0,
	}
}

func convertAuthNSilo(r *attrReader) model.AuthNPolicySilo {
	return model.AuthNPolicySilo{
		Object:         r.object(),
		Enforced:       r.boolv("msDS-AuthNPolicySiloEnforced"),
		Members:        r.strs("msDS-AuthNPolicySiloMembers"),
		UserPolicy:     r.str("msDS-UserAuthNPolicy"),
		ServicePolicy:  r.str("msDS-ServiceAuthNPolicy"),
		ComputerPolicy: r.str("msDS-ComputerAuthNPolicy"),
	}
}
