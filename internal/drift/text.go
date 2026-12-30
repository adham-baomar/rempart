// internal/drift/text.go
//
// Sorties texte et JSON de la dérive.

package drift

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/adham-baomar/rempart/internal/fsutil"
)

var categoryTitles = map[string]string{
	CategoryMembership: "Membres des groupes privilégiés",
	CategoryTier0:      "Comptes du Tier 0",
	CategoryController: "Contrôleurs de domaine",
	CategoryAccount:    "Attributs des comptes du Tier 0",
	CategoryDelegation: "Délégations vers un DC ou krbtgt",
	CategoryRights:     "Droits et propriétaires",
	CategoryGPO:        "GPO appliquées au Tier 0",
	CategoryADCS:       "Services de certificats (AD CS)",
	CategoryTrust:      "Approbations",
}

var kindMarks = map[string]string{KindAdded: "+", KindRemoved: "-", KindModified: "~"}

// Risks compte les changements qui élargissent l'exposition.
func (r *Report) Risks() int {
	n := 0
	for _, c := range r.Changes {
		if c.Risk {
			n++
		}
	}
	return n
}

// WriteJSON écrit le rapport de dérive en JSON indenté.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// WriteFile écrit le JSON dans un fichier réservé au compte courant.
func (r *Report) WriteFile(path string) error {
	return fsutil.WriteAtomic(path, ".rempart-drift-*", r.WriteJSON)
}

// WriteText écrit le résumé lisible.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	const layout = "2006-01-02 15:04 UTC"
	fmt.Fprintf(&b, "Dérive du Tier 0, domaine %s\n", r.Domain)
	fmt.Fprintf(&b, "Référence : %s, %d comptes Tier 0\n", r.Reference.CollectedAt.UTC().Format(layout), r.Reference.Tier0)
	fmt.Fprintf(&b, "Actuel    : %s, %d comptes Tier 0\n", r.Current.CollectedAt.UTC().Format(layout), r.Current.Tier0)

	if r.Reference.SignedBy != "" {
		fmt.Fprintf(&b, "Référence signée par %s\n", clean(r.Reference.SignedBy))
	}

	category := ""
	for _, c := range r.Changes {
		if c.Category != category {
			category = c.Category
			fmt.Fprintf(&b, "\n%s\n", categoryTitles[category])
		}
		mark := "  "
		if c.Risk {
			mark = "! "
		}
		fmt.Fprintf(&b, "  %s%s %s", mark, kindMarks[c.Kind], clean(c.Object))
		if c.Field != "" {
			fmt.Fprintf(&b, " : %s", clean(c.Field))
		}
		switch {
		case c.Kind == KindModified:
			fmt.Fprintf(&b, " : %s -> %s", orNone(c.Before), orNone(c.After))
		case c.After != "":
			fmt.Fprintf(&b, " : %s", clean(c.After))
		case c.Before != "":
			fmt.Fprintf(&b, " : %s", clean(c.Before))
		}
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	if len(r.NotComparable) > 0 {
		b.WriteString("Non comparable\n")
		for _, s := range r.NotComparable {
			fmt.Fprintf(&b, "  ? %s : %s\n", s.What, s.Reason)
		}
		b.WriteByte('\n')
	}
	switch {
	case len(r.Changes) == 0 && len(r.NotComparable) == 0:
		b.WriteString("Aucun changement du Tier 0.\n")
	case len(r.Changes) == 0:
		b.WriteString("Aucun changement dans ce qui a pu être comparé.\n")
	default:
		fmt.Fprintf(&b, "%d changement(s), dont %d à vérifier (!).\n", len(r.Changes), r.Risks())
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// clean neutralise les caractères de contrôle et de mise en forme venus de
// l'annuaire (un nom ne doit pas pouvoir écrire dans le terminal).
func clean(s string) string {
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) {
			return '?'
		}
		return c
	}, s)
}

func orNone(s string) string {
	if s == "" {
		return "(vide)"
	}
	return clean(s)
}
