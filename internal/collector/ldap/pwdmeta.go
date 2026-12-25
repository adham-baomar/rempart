// internal/collector/ldap/pwdmeta.go
//
// Métadonnées de réplication des mots de passe (v2.4), lues objet par objet
// pour les comptes privilégiés. Seules les dates d'écriture de pwdLastSet et
// de unicodePwd sont conservées : le mot de passe n'est jamais demandé.
package ldap

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

// CollectPasswordMetadata renvoie, par DN, les métadonnées des comptes lus. Un
// compte illisible est absent du résultat et signalé par un avertissement.
func (c *Conn) CollectPasswordMetadata(ctx context.Context, dns []string, opts CollectOptions) (map[string]model.PasswordMetadata, []string, error) {
	out := make(map[string]model.PasswordMetadata, len(dns))
	var warnings []string
	for _, dn := range dns {
		req := goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases, 0, 0, false,
			"(objectClass=*)", []string{attrReplMeta}, nil)
		e, _, err := c.SearchPagedAll(ctx, req, opts.PageSize)
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return nil, warnings, context.Canceled
		}
		switch {
		case err != nil:
			warnings = append(warnings, fmt.Sprintf("métadonnées du mot de passe de %s illisibles : %v", dn, err))
		case len(e) != 1 || len(e[0].GetEqualFoldAttributeValues(attrReplMeta)) == 0:
			warnings = append(warnings, fmt.Sprintf("métadonnées du mot de passe de %s non renvoyées", dn))
		default:
			out[dn] = passwordMetadata(e[0].GetEqualFoldAttributeValues(attrReplMeta))
		}
	}
	c.log.Info("collection terminée", "collection", "métadonnées des mots de passe", "comptes", len(out), "avertissements", len(warnings))
	return out, warnings, nil
}

// passwordMetadata extrait les deux dates des métadonnées (une valeur XML par
// attribut, terminée par NUL).
func passwordMetadata(values []string) model.PasswordMetadata {
	var out model.PasswordMetadata
	for _, v := range values {
		var m struct {
			Name    string `xml:"pszAttributeName"`
			Changed string `xml:"ftimeLastOriginatingChange"`
		}
		if xml.Unmarshal([]byte(strings.Trim(v, "\x00\r\n\t ")), &m) != nil {
			continue
		}
		t, err := time.Parse(time.RFC3339, m.Changed)
		if err != nil || t.Year() <= 1601 {
			continue
		}
		switch {
		case strings.EqualFold(m.Name, "pwdLastSet"):
			out.PwdLastSetChanged = &t
		case strings.EqualFold(m.Name, "unicodePwd"):
			out.UnicodePwdChanged = &t
		}
	}
	return out
}
