// internal/collector/ldap/containers.go
//
// Collecte des objets structurels du domaine : racine (domainDNS), UO,
// conteneurs et Builtin avec leurs liens de GPO (gPLink, gPOptions), objets GPO
// (CN=Policies,CN=System) et AdminSDHolder (CN=AdminSDHolder,CN=System). Leurs
// descripteurs de sécurité sont lus si CollectOptions.SecurityDescriptors.
//
// Collecte non bloquante : son échec n'empêche pas l'analyse, il retire
// seulement la source ldap_containers (les chemins de contrôle se limitent
// alors aux ACL propres des comptes, groupes et ordinateurs).
package ldap

import (
	"context"
	"errors"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	// Les conteneurs de la partition : les UO, les conteneurs génériques
	// (CN=Users, CN=Computers, CN=System…), Builtin et la racine du domaine.
	filterContainers = "(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain)(objectClass=domainDNS))"
	filterGPOs       = "(objectClass=groupPolicyContainer)"
	filterAnyObject  = "(objectClass=*)"
)

// CollectContainers lit les conteneurs, les GPO et AdminSDHolder du domaine.
func (c *Conn) CollectContainers(ctx context.Context, rd *RootDSE, opts CollectOptions) (*model.Containers, []string, error) {
	base := rd.DefaultNamingContext
	if base == "" {
		return nil, nil, errors.New("RootDSE sans defaultNamingContext")
	}
	out := &model.Containers{}
	var warnings []string

	items, w, err := collection[model.Container]{
		name: "conteneurs et UO", baseDN: base, filter: filterContainers,
		attrs: attributeList(objectAttributes, []string{"gPLink", "gPOptions"}),
		convert: func(r *attrReader) model.Container {
			return model.Container{Object: r.object(), GPLink: r.str("gPLink"), GPOptions: r.intv("gPOptions")}
		},
	}.run(ctx, c, opts)
	warnings = append(warnings, w...)
	if err != nil {
		return nil, warnings, err
	}
	out.Items = items

	gpos, w, err := optional(collection[model.GPO]{
		name: "GPO", baseDN: "CN=Policies,CN=System," + base, filter: filterGPOs,
		attrs: attributeList(objectAttributes, []string{"displayName", "gPCFileSysPath", "flags", "versionNumber"}),
		convert: func(r *attrReader) model.GPO {
			return model.GPO{
				Object: r.object(), DisplayName: r.str("displayName"), FileSysPath: r.str("gPCFileSysPath"),
				Flags: r.intv("flags"), Version: r.intv("versionNumber"),
			}
		},
	}.run(ctx, c, opts))
	warnings = append(warnings, w...)
	if err != nil {
		return nil, warnings, err
	}
	out.GPOs = gpos

	// AdminSDHolder n'a pas d'enfant : une recherche sur son sous-arbre ne
	// renvoie que lui.
	holder, w, err := optional(collection[model.Object]{
		name: "AdminSDHolder", baseDN: "CN=AdminSDHolder,CN=System," + base, filter: filterAnyObject,
		attrs:   objectAttributes,
		convert: func(r *attrReader) model.Object { return r.object() },
	}.run(ctx, c, opts))
	warnings = append(warnings, w...)
	if err != nil {
		return nil, warnings, err
	}
	if len(holder) > 0 {
		out.AdminSDHolder = &holder[0]
	}
	return out, warnings, nil
}
