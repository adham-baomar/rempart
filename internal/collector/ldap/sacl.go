// internal/collector/ldap/sacl.go
//
// Lecture des SACL d'une liste courte d'objets (v2.0-beta.4, --collect-sacl).
// Chaque objet est lu par une recherche de portée « base » avec le contrôle
// SD_FLAGS réduit à SACL_SECURITY_INFORMATION : sans SeSecurityPrivilege,
// l'attribut est omis de la réponse (ou la lecture est refusée) et l'objet est
// marqué illisible, jamais « sans SACL ». Lecture seule.
package ldap

import (
	"context"
	"fmt"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

// ReadSACLs renvoie objs complétés de la SACL lue (ou de l'erreur). Une erreur
// n'est renvoyée que si la connexion elle-même échoue (contexte annulé) ; les
// objets individuels illisibles produisent un avertissement.
func (c *Conn) ReadSACLs(ctx context.Context, objs []model.SACLObject) ([]model.SACLObject, []string, error) {
	var warnings []string
	out := make([]model.SACLObject, 0, len(objs))
	for _, o := range objs {
		if err := ctx.Err(); err != nil {
			return nil, warnings, err
		}
		req := goldap.NewSearchRequest(o.DN, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 1, 0, false,
			"(objectClass=*)", []string{AttrSecurityDescriptor}, nil)
		req, err := WithSDFlags(req, SDSACL)
		if err != nil {
			return nil, warnings, err
		}
		res, err := c.Search(ctx, req)
		switch {
		case err != nil:
			o.Error = err.Error()
		case len(res.Entries) == 0:
			o.Error = "objet introuvable"
		default:
			if sd := SecurityDescriptor(res.Entries[0]); len(sd) > 0 {
				o.SecurityDescriptor, o.Readable = sd, true
			} else {
				o.Error = "SACL non renvoyée : le compte doit détenir SeSecurityPrivilege (« Gérer le journal d'audit et de sécurité »)"
			}
		}
		if !o.Readable {
			warnings = append(warnings, fmt.Sprintf("SACL de %s (%s) illisible : %s", o.Name, o.DN, o.Error))
		}
		out = append(out, o)
	}
	return out, warnings, nil
}
