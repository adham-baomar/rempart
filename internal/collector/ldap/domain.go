// internal/collector/ldap/domain.go
//
// Objet domaine : SID, politique de mots de passe par défaut, quota de création
// de comptes machine, niveaux fonctionnels, et nom NetBIOS (lu dans la
// partition Configuration, objet crossRef de la partition du domaine).
package ldap

import (
	"context"
	"fmt"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

var domainAttributes = []string{
	"objectGUID", "objectSid", "name", "objectClass", "whenCreated", "whenChanged",
	"ms-DS-MachineAccountQuota", "msDS-Behavior-Version",
	"minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties",
	"lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
}

// CollectDomain lit l'objet domaine désigné par le RootDSE.
func (c *Conn) CollectDomain(ctx context.Context, rd *RootDSE, opts CollectOptions) (model.Domain, []string, error) {
	req := goldap.NewSearchRequest(rd.DefaultNamingContext, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
		0, 0, false, "(objectClass=domain)", domainAttributes, nil)
	if opts.SecurityDescriptors {
		var err error
		if req, err = WithSDFlags(req, SDFlagsAudit); err != nil {
			return model.Domain{}, nil, err
		}
	}
	res, err := c.Search(ctx, req)
	if err != nil {
		return model.Domain{}, nil, fmt.Errorf("lecture de l'objet domaine : %w", err)
	}
	if len(res.Entries) != 1 {
		return model.Domain{}, nil, fmt.Errorf("objet domaine %s introuvable", rd.DefaultNamingContext)
	}
	r := newAttrReader(res.Entries[0])

	maq := 10 // valeur par défaut si l'attribut est absent
	if v, ok := r.int64v("ms-DS-MachineAccountQuota"); ok {
		maq = int(v)
	}
	pwdProps, _ := r.uint32v("pwdProperties")

	d := model.Domain{
		Object:                r.object(),
		DNSName:               rd.DomainDNSName(),
		SID:                   r.sid("objectSid"),
		ForestDNSName:         rd.ForestDNSName(),
		DomainFunctionalLevel: int(rd.DomainFunctionality),
		ForestFunctionalLevel: int(rd.ForestFunctionality),
		FunctionalLevelLabel:  rd.DomainFunctionality.String(),
		MachineAccountQuota:   maq,
		PasswordPolicy: model.PasswordPolicy{
			MinLength:          r.intv("minPwdLength"),
			HistoryLength:      r.intv("pwdHistoryLength"),
			MaxAge:             r.interval("maxPwdAge"),
			MinAge:             r.interval("minPwdAge"),
			Properties:         pwdProps,
			LockoutThreshold:   r.intv("lockoutThreshold"),
			LockoutDuration:    r.interval("lockoutDuration"),
			LockoutObservation: r.interval("lockOutObservationWindow"),
		},
	}
	warnings := r.errs
	if d.SID.IsZero() {
		return d, warnings, fmt.Errorf("SID du domaine absent de %s", rd.DefaultNamingContext)
	}

	nb, err := c.netBIOSName(ctx, rd)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("nom NetBIOS du domaine illisible : %v", err))
	}
	d.NetBIOSName = nb
	return d, warnings, nil
}

// netBIOSName lit nETBIOSName sur le crossRef de la partition du domaine.
func (c *Conn) netBIOSName(ctx context.Context, rd *RootDSE) (string, error) {
	base := "CN=Partitions," + rd.ConfigurationNamingContext
	filter := fmt.Sprintf("(&(objectClass=crossRef)(nCName=%s))", goldap.EscapeFilter(rd.DefaultNamingContext))
	req := goldap.NewSearchRequest(base, goldap.ScopeSingleLevel, goldap.NeverDerefAliases,
		0, 0, false, filter, []string{"nETBIOSName"}, nil)
	res, err := c.Search(ctx, req)
	if err != nil {
		return "", err
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("crossRef de %s introuvable", rd.DefaultNamingContext)
	}
	return res.Entries[0].GetEqualFoldAttributeValue("nETBIOSName"), nil
}
