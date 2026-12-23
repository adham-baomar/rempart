// internal/collector/ldap/trusts.go
//
// Relations d'approbation : objets trustedDomain sous CN=System. Lecture seule,
// sans nTSecurityDescriptor (les ACL des objets d'approbation ne sont pas
// analysées).
package ldap

import (
	"context"
	"errors"

	"github.com/adham-baomar/rempart/internal/model"
)

const filterTrusts = "(objectClass=trustedDomain)"

var trustAttributes = []string{
	"trustPartner", "flatName", "securityIdentifier", "trustDirection", "trustType",
	"trustAttributes", "msDS-SupportedEncryptionTypes",
}

// CollectTrusts lit les relations d'approbation du domaine. Un domaine sans
// approbation renvoie une liste vide.
func (c *Conn) CollectTrusts(ctx context.Context, rd *RootDSE, opts CollectOptions) ([]model.Trust, []string, error) {
	base := rd.DefaultNamingContext
	if base == "" {
		return nil, nil, errors.New("RootDSE sans defaultNamingContext")
	}
	// Les ACL des objets d'approbation ne servent à aucune règle : inutile de
	// les demander.
	opts.SecurityDescriptors = false
	items, w, err := optional(collection[model.Trust]{
		name: "approbations", baseDN: "CN=System," + base, filter: filterTrusts,
		attrs: attributeList(objectAttributes, trustAttributes),
		convert: func(r *attrReader) model.Trust {
			t := model.Trust{Object: r.object(), Partner: r.str("trustPartner"), FlatName: r.str("flatName")}
			if sid := r.sid("securityIdentifier"); !sid.IsZero() {
				t.SID = sid.String()
			}
			t.Direction, _ = r.uint32v("trustDirection")
			t.Type, _ = r.uint32v("trustType")
			t.Attributes, _ = r.uint32v("trustAttributes")
			t.EncryptionTypes, t.EncryptionTypesSet = r.uint32v("msDS-SupportedEncryptionTypes")
			return t
		},
	}.run(ctx, c, opts))
	if items == nil && err == nil {
		items = []model.Trust{}
	}
	return items, w, err
}
