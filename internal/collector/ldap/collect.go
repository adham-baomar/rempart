// internal/collector/ldap/collect.go
//
// Mécanique commune aux collectes d'objets : recherche paginée sur la partition
// du domaine, lecture des ACL (SD_FLAGS), conversion typée, complétion des
// attributs à plage, et remontée des anomalies sous forme d'avertissements.
package ldap

import (
	"context"
	"fmt"

	goldap "github.com/go-ldap/ldap/v3"
)

// CollectOptions règle les collectes d'objets.
type CollectOptions struct {
	PageSize uint32 // 0 = DefaultPageSize
	// SecurityDescriptors : lire nTSecurityDescriptor (OWNER|GROUP|DACL) de chaque
	// objet. Indispensable aux règles d'ACL ; augmente le volume d'environ 30 %.
	SecurityDescriptors bool
}

// maxConversionWarnings limite le nombre d'anomalies détaillées par collection.
const maxConversionWarnings = 20

// collection décrit une collecte d'objets de type T.
type collection[T any] struct {
	name    string // pour les messages (« utilisateurs »)
	baseDN  string
	filter  string
	attrs   []string
	convert func(r *attrReader) T
	// ranged renvoie la fonction qui ajoute des valeurs lues par plage à
	// l'attribut attr de l'objet (nil si l'attribut n'est pas conservé).
	ranged func(item *T, attr string) func([]string)
}

// run exécute la collecte. Une erreur n'est renvoyée que si la recherche
// elle-même échoue ; les anomalies d'objets deviennent des avertissements.
func (col collection[T]) run(ctx context.Context, c *Conn, opts CollectOptions) ([]T, []string, error) {
	req := goldap.NewSearchRequest(col.baseDN, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, 0, false, col.filter, col.attrs, nil)
	if opts.SecurityDescriptors {
		var err error
		if req, err = WithSDFlags(req, SDFlagsAudit); err != nil {
			return nil, nil, err
		}
	}

	var (
		items     []T
		pending   []pendingRange
		convErrs  []string
		convTotal int
		missingSD int
	)
	_, err := c.SearchPaged(ctx, req, opts.PageSize, func(e *goldap.Entry) error {
		ranges := normalizeRanged(e)
		r := newAttrReader(e)
		items = append(items, col.convert(r))
		idx := len(items) - 1

		convTotal += len(r.errs)
		if room := maxConversionWarnings - len(convErrs); room > 0 {
			if len(r.errs) > room {
				r.errs = r.errs[:room]
			}
			convErrs = append(convErrs, r.errs...)
		}
		if opts.SecurityDescriptors && SecurityDescriptor(e) == nil {
			missingSD++
		}
		for attr, next := range ranges {
			if col.ranged == nil {
				continue
			}
			attr := attr
			if col.ranged(&items[idx], attr) == nil {
				continue
			}
			pending = append(pending, pendingRange{
				dn:   e.DN,
				attr: attr,
				next: next,
				apply: func(values []string) {
					if f := col.ranged(&items[idx], attr); f != nil {
						f(values)
					}
				},
			})
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("collecte des %s : %w", col.name, err)
	}

	warnings := c.completeRanges(ctx, pending)
	warnings = append(warnings, convErrs...)
	if convTotal > len(convErrs) {
		warnings = append(warnings, fmt.Sprintf("%s : %d autres valeurs d'attributs illisibles ignorées", col.name, convTotal-len(convErrs)))
	}
	if missingSD > 0 {
		warnings = append(warnings, fmt.Sprintf("%s : %d objet(s) sur %d sans nTSecurityDescriptor lisible (droits du compte d'audit insuffisants ?)", col.name, missingSD, len(items)))
	}
	c.log.Info("collection terminée", "collection", col.name, "objets", len(items), "plages", len(pending), "avertissements", len(warnings))
	return items, warnings, nil
}
