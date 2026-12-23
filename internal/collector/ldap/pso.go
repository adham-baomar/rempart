// internal/collector/ldap/pso.go
//
// Stratégies de mot de passe affinées (PSO) : objets msDS-PasswordSettings du
// conteneur CN=Password Settings Container,CN=System. Lecture seule, sans
// nTSecurityDescriptor.
//
// Les paramètres d'une PSO ne sont lisibles par défaut que par les Admins du
// domaine. Avec un compte qui n'a pas ce droit, l'objet est renvoyé sans ses
// attributs msDS-* : la PSO est alors marquée illisible (Readable=false) et un
// avertissement est produit.
package ldap

import (
	"context"
	"errors"
	"fmt"

	"github.com/adham-baomar/rempart/internal/model"
)

const filterPSO = "(objectClass=msDS-PasswordSettings)"

var psoAttributes = []string{
	"msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength",
	"msDS-PasswordComplexityEnabled", "msDS-PasswordReversibleEncryptionEnabled",
	"msDS-MaximumPasswordAge", "msDS-MinimumPasswordAge",
	"msDS-LockoutThreshold", "msDS-LockoutDuration", "msDS-LockoutObservationWindow",
	"msDS-PSOAppliesTo",
}

// CollectPSO lit les PSO du domaine. Un domaine sans PSO (ou sans conteneur,
// niveau fonctionnel antérieur à 2008) renvoie une liste vide.
func (c *Conn) CollectPSO(ctx context.Context, rd *RootDSE, opts CollectOptions) ([]model.PasswordSettings, []string, error) {
	base := rd.DefaultNamingContext
	if base == "" {
		return nil, nil, errors.New("RootDSE sans defaultNamingContext")
	}
	opts.SecurityDescriptors = false
	items, w, err := optional(collection[model.PasswordSettings]{
		name: "PSO", baseDN: "CN=Password Settings Container,CN=System," + base, filter: filterPSO,
		attrs:   attributeList(objectAttributes, psoAttributes),
		convert: convertPSO,
	}.run(ctx, c, opts))
	if err != nil {
		return nil, w, err
	}
	if items == nil {
		items = []model.PasswordSettings{}
	}
	for _, p := range items {
		if !p.Readable {
			w = append(w, fmt.Sprintf("PSO %s : paramètres illisibles (droits insuffisants, lecture réservée par défaut aux Admins du domaine) ; règles PSO non évaluées", p.Name))
		}
	}
	return items, w, nil
}

func convertPSO(r *attrReader) model.PasswordSettings {
	p := model.PasswordSettings{Object: r.object()}
	prec, ok := r.int64v("msDS-PasswordSettingsPrecedence")
	p.Readable = ok
	p.Precedence = int(prec)
	p.MinLength = r.intv("msDS-MinimumPasswordLength")
	p.HistoryLength = r.intv("msDS-PasswordHistoryLength")
	p.Complexity = r.boolv("msDS-PasswordComplexityEnabled")
	p.Reversible = r.boolv("msDS-PasswordReversibleEncryptionEnabled")
	p.MaxAge = r.interval("msDS-MaximumPasswordAge")
	p.MinAge = r.interval("msDS-MinimumPasswordAge")
	p.LockoutThreshold = r.intv("msDS-LockoutThreshold")
	p.LockoutDuration = r.interval("msDS-LockoutDuration")
	p.LockoutObservation = r.interval("msDS-LockoutObservationWindow")
	p.AppliesTo = r.strs("msDS-PSOAppliesTo")
	return p
}
