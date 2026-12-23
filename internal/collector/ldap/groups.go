// internal/collector/ldap/groups.go
//
// Collecte des groupes de la partition du domaine, avec la liste complète des
// membres directs (lecture par plages au-delà de 1500 membres, voir range.go).
// Les groupes de la partition Builtin (Administrators, Account Operators…) sont
// inclus : ils sont sous CN=Builtin du domaine.
package ldap

import (
	"context"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

const filterGroups = "(objectClass=group)"

// CollectGroups lit les groupes et leurs membres directs.
func (c *Conn) CollectGroups(ctx context.Context, rd *RootDSE, opts CollectOptions) ([]model.Group, []string, error) {
	col := collection[model.Group]{
		name:   "groupes",
		baseDN: rd.DefaultNamingContext,
		filter: filterGroups,
		attrs:  attributeList(principalAttributes, []string{"groupType", "member"}),
		convert: func(r *attrReader) model.Group {
			gt, _ := r.uint32v("groupType")
			return model.Group{
				Principal: r.principal(),
				GroupType: gt,
				Scope:     model.GroupScope(gt),
				Security:  gt&model.GroupTypeSecurity != 0,
				Members:   r.strs("member"),
			}
		},
		ranged: func(g *model.Group, attr string) func([]string) {
			if strings.EqualFold(attr, "member") {
				return func(v []string) { g.Members = append(g.Members, v...) }
			}
			return appendMemberOf(&g.Principal, attr)
		},
	}
	return col.run(ctx, c, opts)
}
