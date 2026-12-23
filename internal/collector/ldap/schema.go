// internal/collector/ldap/schema.go
//
// Lecture du schéma de la forêt (attributs et classes) et des droits étendus
// (CN=Extended-Rights de la partition de configuration). Ces données nomment les
// GUID des ACE objet et relient chaque attribut à son jeu de propriétés.
//
// Volume typique : 1 500 à 5 000 attributs (davantage avec Exchange), 300 à
// 1 000 classes, environ 100 droits étendus. Aucun descripteur de sécurité n'est
// demandé : le schéma est lisible par tout utilisateur authentifié.
package ldap

import (
	"context"
	"fmt"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const (
	filterAttributeSchema    = "(objectClass=attributeSchema)"
	filterClassSchema        = "(objectClass=classSchema)"
	filterControlAccessRight = "(objectClass=controlAccessRight)"
	extendedRightsRDN        = "CN=Extended-Rights,"
)

// CollectSchema lit les attributs, les classes et les droits étendus.
// Les trois lectures sont nécessaires à un index cohérent : la première erreur
// de recherche est renvoyée.
func (c *Conn) CollectSchema(ctx context.Context, rd *RootDSE, opts CollectOptions) (*model.Schema, []string, error) {
	if rd.SchemaNamingContext == "" || rd.ConfigurationNamingContext == "" {
		return nil, nil, fmt.Errorf("RootDSE sans schemaNamingContext ni configurationNamingContext")
	}
	// Le schéma ne porte pas d'ACL utiles à l'audit : on ne les lit pas.
	opts.SecurityDescriptors = false

	attrs := collection[model.SchemaAttribute]{
		name:   "attributs du schéma",
		baseDN: rd.SchemaNamingContext,
		filter: filterAttributeSchema,
		attrs:  []string{"lDAPDisplayName", "schemaIDGUID", "attributeSecurityGUID", "searchFlags"},
		convert: func(r *attrReader) model.SchemaAttribute {
			flags, _ := r.uint32v("searchFlags")
			return model.SchemaAttribute{
				Name:         r.str("lDAPDisplayName"),
				SchemaIDGUID: r.guid("schemaIDGUID"),
				PropertySet:  r.guid("attributeSecurityGUID"),
				SearchFlags:  flags,
			}
		},
	}
	classes := collection[model.SchemaClass]{
		name:   "classes du schéma",
		baseDN: rd.SchemaNamingContext,
		filter: filterClassSchema,
		attrs:  []string{"lDAPDisplayName", "schemaIDGUID"},
		convert: func(r *attrReader) model.SchemaClass {
			return model.SchemaClass{Name: r.str("lDAPDisplayName"), SchemaIDGUID: r.guid("schemaIDGUID")}
		},
	}
	rights := collection[model.ExtendedRight]{
		name:   "droits étendus",
		baseDN: extendedRightsRDN + rd.ConfigurationNamingContext,
		filter: filterControlAccessRight,
		attrs:  []string{"cn", "displayName", "rightsGuid", "validAccesses", "appliesTo"},
		convert: func(r *attrReader) model.ExtendedRight {
			va, _ := r.uint32v("validAccesses")
			return model.ExtendedRight{
				Name:          r.str("cn"),
				DisplayName:   r.str("displayName"),
				RightsGUID:    r.textGUID("rightsGuid"),
				ValidAccesses: winsec.AccessMask(va),
				AppliesTo:     r.textGUIDs("appliesTo"),
			}
		},
	}

	schema := &model.Schema{}
	var warnings []string
	var err error
	var w []string
	if schema.Attributes, w, err = attrs.run(ctx, c, opts); err != nil {
		return nil, warnings, err
	}
	warnings = append(warnings, w...)
	if schema.Classes, w, err = classes.run(ctx, c, opts); err != nil {
		return nil, warnings, err
	}
	warnings = append(warnings, w...)
	if schema.ExtendedRights, w, err = rights.run(ctx, c, opts); err != nil {
		return nil, warnings, err
	}
	warnings = append(warnings, w...)

	schema.Attributes = dropZeroGUID(schema.Attributes, func(a model.SchemaAttribute) winsec.GUID { return a.SchemaIDGUID })
	schema.Classes = dropZeroGUID(schema.Classes, func(c model.SchemaClass) winsec.GUID { return c.SchemaIDGUID })
	schema.ExtendedRights = dropZeroGUID(schema.ExtendedRights, func(r model.ExtendedRight) winsec.GUID { return r.RightsGUID })
	return schema, warnings, nil
}

// textGUID lit un GUID stocké sous forme de texte (rightsGuid, appliesTo),
// contrairement à schemaIDGUID qui est binaire.
func (r *attrReader) textGUID(attr string) winsec.GUID {
	s := r.str(attr)
	if s == "" {
		return winsec.GUID{}
	}
	g, err := winsec.ParseGUID(s)
	if err != nil {
		r.fail(attr, err)
		return winsec.GUID{}
	}
	return g
}

func (r *attrReader) textGUIDs(attr string) []winsec.GUID {
	var out []winsec.GUID
	for _, s := range r.strs(attr) {
		g, err := winsec.ParseGUID(s)
		if err != nil {
			r.fail(attr, err)
			continue
		}
		out = append(out, g)
	}
	return out
}

// dropZeroGUID écarte les entrées sans GUID (attribut illisible) : elles ne
// pourraient rien nommer et fausseraient l'index.
func dropZeroGUID[T any](items []T, key func(T) winsec.GUID) []T {
	out := items[:0]
	for _, it := range items {
		if !key(it).IsZero() {
			out = append(out, it)
		}
	}
	return out
}
