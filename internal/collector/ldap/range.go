// internal/collector/ldap/range.go
//
// Récupération par plages des attributs multivalués ([MS-ADTS] §3.1.1.3.1.3.3).
//
// Au-delà de MaxValRange valeurs (1500 par défaut), AD ne renvoie qu'une
// tranche sous un nom d'attribut modifié, par exemple « member;range=0-1499 ».
// Sans traitement, un groupe de 5000 membres semblerait n'en avoir que 1500 :
// un compte privilégié pourrait échapper à l'audit.
//
// Les plages restantes ne sont PAS demandées pendant la recherche paginée en
// cours : imbriquer une requête dans le rappel pourrait bloquer la connexion
// (le lecteur réseau attend que le rappel consomme la page). On mémorise les
// attributs incomplets, puis on les complète une fois la recherche terminée.
package ldap

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// maxRangeRequests évite une boucle infinie face à un serveur incohérent
// (1 million de valeurs avec des plages de 1500).
const maxRangeRequests = 700

// pendingRange décrit un attribut dont il reste des valeurs à lire.
type pendingRange struct {
	dn    string
	attr  string // nom de base, ex. « member »
	next  int    // première valeur manquante
	apply func(values []string)
}

// parseRangedName découpe « member;range=0-1499 » ; end = -1 pour « * ».
func parseRangedName(name string) (base string, start, end int, ok bool) {
	i := strings.Index(strings.ToLower(name), ";range=")
	if i < 0 {
		return "", 0, 0, false
	}
	base = name[:i]
	spec := name[i+len(";range="):]
	from, to, found := strings.Cut(spec, "-")
	if !found {
		return "", 0, 0, false
	}
	start, err := strconv.Atoi(from)
	if err != nil || start < 0 {
		return "", 0, 0, false
	}
	if to == "*" {
		return base, start, -1, true
	}
	end, err = strconv.Atoi(to)
	if err != nil || end < start {
		return "", 0, 0, false
	}
	return base, start, end, true
}

// normalizeRanged renomme les attributs à plage en leur nom de base (pour que
// la lecture typée les voie) et renvoie, pour chacun encore incomplet, l'indice
// de la prochaine valeur à demander.
func normalizeRanged(e *goldap.Entry) map[string]int {
	var pending map[string]int
	for _, a := range e.Attributes {
		base, _, end, ok := parseRangedName(a.Name)
		if !ok {
			continue
		}
		a.Name = base
		if end >= 0 {
			if pending == nil {
				pending = map[string]int{}
			}
			pending[base] = end + 1
		}
	}
	return pending
}

// fetchRemainingRange lit les valeurs de attr à partir de l'indice start.
func (c *Conn) fetchRemainingRange(ctx context.Context, dn, attr string, start int) ([]string, error) {
	var out []string
	for i := 0; i < maxRangeRequests; i++ {
		req := goldap.NewSearchRequest(dn, goldap.ScopeBaseObject, goldap.NeverDerefAliases,
			0, 0, false, "(objectClass=*)", []string{fmt.Sprintf("%s;range=%d-*", attr, start)}, nil)
		res, err := c.Search(ctx, req)
		if err != nil {
			return out, fmt.Errorf("lecture par plage de %s sur %s : %w", attr, dn, err)
		}
		if len(res.Entries) != 1 {
			return out, fmt.Errorf("lecture par plage de %s sur %s : objet introuvable", attr, dn)
		}
		var (
			found bool
			end   int
		)
		for _, a := range res.Entries[0].Attributes {
			base, from, to, ok := parseRangedName(a.Name)
			if !ok || !strings.EqualFold(base, attr) {
				continue
			}
			if from != start {
				return out, fmt.Errorf("lecture par plage de %s sur %s : plage %d demandée, %d reçue", attr, dn, start, from)
			}
			out = append(out, a.Values...)
			found, end = true, to
		}
		if !found || end < 0 {
			return out, nil // plus de plage : dernière tranche reçue (« -* »)
		}
		start = end + 1
	}
	return out, fmt.Errorf("lecture par plage de %s sur %s : plus de %d requêtes, abandon", attr, dn, maxRangeRequests)
}

// completeRanges termine toutes les lectures en attente. Les erreurs sont
// renvoyées sous forme d'avertissements (valeurs partielles conservées).
func (c *Conn) completeRanges(ctx context.Context, pending []pendingRange) []string {
	var warnings []string
	for _, p := range pending {
		if ctx.Err() != nil {
			warnings = append(warnings, fmt.Sprintf("lecture par plage interrompue : %v", ctx.Err()))
			return warnings
		}
		values, err := c.fetchRemainingRange(ctx, p.dn, p.attr, p.next)
		p.apply(values)
		if err != nil {
			warnings = append(warnings, err.Error()+" (liste incomplète)")
		}
	}
	return warnings
}
