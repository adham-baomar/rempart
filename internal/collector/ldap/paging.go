// internal/collector/ldap/paging.go
//
// Recherche paginée (RFC 2696, contrôle 1.2.840.113556.1.4.319).
//
// AD limite chaque réponse à MaxPageSize entrées (1000 par défaut) : sans
// pagination, une recherche sur une grande forêt échoue en sizeLimitExceeded.
// Les entrées sont livrées au fil de l'eau au rappel, page après page, sans
// jamais tenir toute la collection en mémoire. Chaque page est bornée par
// RequestTimeout ; l'annulation du contexte interrompt la page en cours.
//
// Si la lecture s'arrête avant la fin (erreur du rappel, ErrStopSearch,
// annulation), le curseur ouvert côté DC est libéré par une requête de taille 0
// (RFC 2696 §3), pour ne pas consommer la mémoire du DC jusqu'à expiration.
package ldap

import (
	"context"
	"errors"
	"fmt"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// DefaultPageSize correspond à la valeur MaxPageSize par défaut d'AD.
const DefaultPageSize uint32 = 1000

// abandonTimeout borne la libération du curseur serveur après un arrêt anticipé.
const abandonTimeout = 5 * time.Second

// PagedResult résume une recherche paginée.
type PagedResult struct {
	Entries   int
	Pages     int
	Referrals []string
	Stopped   bool // lecture interrompue volontairement par ErrStopSearch
}

// SearchPaged exécute req page par page et livre chaque entrée à fn.
// req n'est pas modifiée. pageSize = 0 utilise DefaultPageSize.
func (c *Conn) SearchPaged(ctx context.Context, req *goldap.SearchRequest, pageSize uint32, fn func(*goldap.Entry) error) (PagedResult, error) {
	var out PagedResult
	if req == nil {
		return out, errors.New("requête de recherche nulle")
	}
	if fn == nil {
		return out, errors.New("rappel de recherche nul")
	}
	if pageSize == 0 {
		pageSize = DefaultPageSize
	}

	paging := goldap.NewControlPaging(pageSize)
	page := withControl(req, paging)

	stopped := false
	wrapped := func(e *goldap.Entry) error {
		err := fn(e)
		if errors.Is(err, ErrStopSearch) {
			stopped = true
		}
		return err
	}

	for {
		sr, err := c.SearchStream(ctx, page, wrapped)
		out.Entries += sr.Entries
		out.Referrals = append(out.Referrals, sr.Referrals...)
		if err != nil || stopped {
			if len(paging.Cookie) > 0 || stopped {
				c.abandonPaging(page, paging)
			}
			if stopped {
				out.Pages++
				out.Stopped = true
				return out, nil
			}
			return out, err
		}
		out.Pages++

		resp, ok := goldap.FindControl(sr.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging)
		if !ok {
			// Le DC n'a pas renvoyé de contrôle de pagination : il a tout livré d'un coup
			// (petit résultat ou serveur sans pagination). Rien d'autre à lire.
			return out, nil
		}
		if len(resp.Cookie) == 0 {
			return out, nil // dernière page
		}
		paging.SetCookie(resp.Cookie)
		c.log.Debug("page LDAP suivante", "base", req.BaseDN, "page", out.Pages+1, "entrées", out.Entries)
	}
}

// abandonPaging libère le curseur côté DC (taille 0 + dernier cookie connu).
// Échec ignoré : le DC finit de toute façon par expirer le curseur.
func (c *Conn) abandonPaging(page *goldap.SearchRequest, paging *goldap.ControlPaging) {
	if len(paging.Cookie) == 0 || c.c.IsClosing() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), abandonTimeout)
	defer cancel()
	abandon := withControl(page, &goldap.ControlPaging{PagingSize: 0, Cookie: paging.Cookie})
	if _, err := c.SearchStream(ctx, abandon, func(*goldap.Entry) error { return nil }); err != nil {
		c.log.Debug("libération du curseur de pagination impossible", "erreur", err)
	}
}

// SearchPagedAll est une commodité pour les petites collections : toutes les
// entrées sont renvoyées en mémoire.
func (c *Conn) SearchPagedAll(ctx context.Context, req *goldap.SearchRequest, pageSize uint32) ([]*goldap.Entry, PagedResult, error) {
	var entries []*goldap.Entry
	res, err := c.SearchPaged(ctx, req, pageSize, func(e *goldap.Entry) error {
		entries = append(entries, e)
		return nil
	})
	if err != nil {
		return nil, res, fmt.Errorf("recherche paginée base=%q : %w", req.BaseDN, err)
	}
	return entries, res, nil
}

// withControl renvoie une copie de req où ctrl remplace tout contrôle de même type.
func withControl(req *goldap.SearchRequest, ctrl goldap.Control) *goldap.SearchRequest {
	cp := *req
	cp.Controls = make([]goldap.Control, 0, len(req.Controls)+1)
	for _, existing := range req.Controls {
		if existing.GetControlType() != ctrl.GetControlType() {
			cp.Controls = append(cp.Controls, existing)
		}
	}
	cp.Controls = append(cp.Controls, ctrl)
	if req.Attributes != nil {
		cp.Attributes = append([]string(nil), req.Attributes...)
	}
	return &cp
}
