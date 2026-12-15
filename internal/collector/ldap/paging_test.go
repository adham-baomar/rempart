// internal/collector/ldap/paging_test.go
package ldap

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
)

// pagingServer simule la pagination d'AD sur total entrées, avec un plafond
// MaxPageSize comme un vrai DC.
func pagingServer(t *testing.T, total int, maxPageSize uint32) *fakeServer {
	t.Helper()
	srv := newFakeServer(t, listenLocal(t))
	srv.searchFn = func(_ string, controls []goldap.Control) ([]fakeEntry, []goldap.Control) {
		pc, ok := goldap.FindControl(controls, goldap.ControlTypePaging).(*goldap.ControlPaging)
		if !ok {
			// Sans pagination, AD renverrait sizeLimitExceeded ; on tronque ici.
			return makeEntries(0, int(maxPageSize)), nil
		}
		start := 0
		if len(pc.Cookie) > 0 {
			start, _ = strconv.Atoi(string(pc.Cookie))
		}
		if pc.PagingSize == 0 { // abandon du curseur
			return nil, []goldap.Control{goldap.NewControlPaging(0)}
		}
		size := pc.PagingSize
		if size > maxPageSize {
			size = maxPageSize
		}
		end := start + int(size)
		if end > total {
			end = total
		}
		resp := goldap.NewControlPaging(0)
		if end < total {
			resp.SetCookie([]byte(strconv.Itoa(end)))
		}
		return makeEntries(start, end), []goldap.Control{resp}
	}
	return srv
}

func makeEntries(from, to int) []fakeEntry {
	out := make([]fakeEntry, 0, to-from)
	for i := from; i < to; i++ {
		out = append(out, fakeEntry{dn: fmt.Sprintf("CN=u%05d,DC=corp,DC=test", i), attrs: map[string][]string{"cn": {fmt.Sprintf("u%05d", i)}}})
	}
	return out
}

func dialFake(t *testing.T, srv *fakeServer) *Conn {
	t.Helper()
	conn, err := Dial(context.Background(), baseOptions(srv.port(), TransportLDAP))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestSearchPagedAllPages(t *testing.T) {
	srv := pagingServer(t, 2500, 1000)
	conn := dialFake(t, srv)

	req := searchAll()
	seen := map[string]bool{}
	res, err := conn.SearchPaged(context.Background(), req, 0, func(e *goldap.Entry) error {
		if seen[e.DN] {
			return fmt.Errorf("doublon %s", e.DN)
		}
		seen[e.DN] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Entries != 2500 || res.Pages != 3 || len(seen) != 2500 || res.Stopped {
		t.Fatalf("résultat inattendu : %+v (%d DN distincts)", res, len(seen))
	}
	if len(req.Controls) != 0 {
		t.Error("la requête de l'appelant ne doit pas être modifiée")
	}

	// Taille de page supérieure au plafond du DC : le DC tronque, on suit les cookies.
	entries, res, err := conn.SearchPagedAll(context.Background(), searchAll(), 5000)
	if err != nil || len(entries) != 2500 || res.Pages != 3 {
		t.Fatalf("SearchPagedAll : %d entrées, %+v, %v", len(entries), res, err)
	}
}

func TestSearchPagedStopReleasesCursor(t *testing.T) {
	srv := pagingServer(t, 2500, 1000)
	conn := dialFake(t, srv)

	n := 0
	res, err := conn.SearchPaged(context.Background(), searchAll(), 500, func(*goldap.Entry) error {
		n++
		if n == 700 { // au milieu de la deuxième page
			return ErrStopSearch
		}
		return nil
	})
	if err != nil || !res.Stopped || res.Entries != 700 {
		t.Fatalf("arrêt : %+v, %v", res, err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	last := srv.requests[len(srv.requests)-1]
	pc, ok := goldap.FindControl(last.controls, goldap.ControlTypePaging).(*goldap.ControlPaging)
	if !ok || pc.PagingSize != 0 || len(pc.Cookie) == 0 {
		t.Fatalf("la dernière requête doit libérer le curseur (taille 0 + cookie), obtenu %+v", last.controls)
	}
}

func TestSearchPagedCallbackError(t *testing.T) {
	srv := pagingServer(t, 1500, 1000)
	conn := dialFake(t, srv)
	boom := errors.New("boom")
	_, err := conn.SearchPaged(context.Background(), searchAll(), 1000, func(e *goldap.Entry) error {
		if e.DN == "CN=u01200,DC=corp,DC=test" {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("erreur du rappel non propagée : %v", err)
	}
}

func TestSearchPagedServerWithoutPaging(t *testing.T) {
	// Serveur qui ignore la pagination (aucun contrôle en réponse) : une seule page.
	srv := newFakeServer(t, listenLocal(t))
	srv.entries = makeEntries(0, 3)
	conn := dialFake(t, srv)
	res, err := conn.SearchPaged(context.Background(), searchAll(), 100, func(*goldap.Entry) error { return nil })
	if err != nil || res.Entries != 3 || res.Pages != 1 {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestSearchPagedCancellation(t *testing.T) {
	srv := pagingServer(t, 3000, 1000)
	conn := dialFake(t, srv)
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	_, err := conn.SearchPaged(ctx, searchAll(), 1000, func(*goldap.Entry) error {
		n++
		if n == 1500 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("erreur = %v ; attendu context.Canceled", err)
	}
}

func TestWithControlReplacesSameType(t *testing.T) {
	req := searchAll()
	req.Controls = []goldap.Control{goldap.NewControlPaging(10), goldap.NewControlManageDsaIT(false)}
	out := withControl(req, goldap.NewControlPaging(99))
	if len(out.Controls) != 2 {
		t.Fatalf("contrôles : %d", len(out.Controls))
	}
	if pc := goldap.FindControl(out.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging); pc.PagingSize != 99 {
		t.Errorf("taille = %d", pc.PagingSize)
	}
	if pc := goldap.FindControl(req.Controls, goldap.ControlTypePaging).(*goldap.ControlPaging); pc.PagingSize != 10 {
		t.Error("la requête d'origine a été modifiée")
	}
}
