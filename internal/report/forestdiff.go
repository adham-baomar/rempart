// internal/report/forestdiff.go
//
// Comparaison de deux rapports de forêt (rempart diff) : score de la forêt,
// domaines apparus ou disparus, puis la comparaison de chaque domaine présent
// des deux côtés (même méthode que pour un rapport de domaine).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// ForestDiff est la comparaison de deux rapports de forêt.
type ForestDiff struct {
	DiffVersion int       `json:"diff_version"`
	Kind        string    `json:"kind"` // toujours KindForest
	Forest      string    `json:"forest"`
	Old         ForestRef `json:"old"`
	New         ForestRef `json:"new"`
	ScoreDelta  float64   `json:"score_delta"`
	LevelDelta  int       `json:"level_delta"`
	// AddedDomains / RemovedDomains : domaines analysés d'un seul côté. Un
	// domaine disparu (non collecté) compte comme une régression : il n'est
	// plus vérifié.
	AddedDomains   []string `json:"added_domains"`
	RemovedDomains []string `json:"removed_domains"`
	Domains        []*Diff  `json:"domains"`
}

// ForestRef résume un des deux rapports de forêt.
type ForestRef struct {
	GeneratedAt   time.Time `json:"generated_at"`
	CollectedAt   time.Time `json:"collected_at"`
	ToolVersion   string    `json:"tool_version"`
	Score         float64   `json:"score"`
	Level         int       `json:"level"`
	Indicative    bool      `json:"indicative"`
	WeakestDomain string    `json:"weakest_domain"`
	Domains       int       `json:"domains"`
}

func forestRefOf(fr *ForestReport) ForestRef {
	return ForestRef{
		GeneratedAt: fr.GeneratedAt, CollectedAt: fr.Forest.CollectedAt, ToolVersion: fr.Tool.Version,
		Score: fr.Score.Score, Level: fr.Score.Level, Indicative: fr.Score.Indicative,
		WeakestDomain: fr.Score.WeakestDomain, Domains: len(fr.Domains),
	}
}

// CompareForest compare deux rapports de forêt. La forêt (domaine racine) doit
// être la même sauf si force est vrai.
func CompareForest(oldR, newR *ForestReport, force bool) (*ForestDiff, error) {
	if !force && !strings.EqualFold(oldR.Forest.RootDomain, newR.Forest.RootDomain) {
		return nil, fmt.Errorf("%w (forêts %s, %s) : ajouter --force pour comparer quand même", ErrDomainMismatch, oldR.Forest.RootDomain, newR.Forest.RootDomain)
	}
	d := &ForestDiff{
		DiffVersion: DiffVersion, Kind: KindForest, Forest: newR.Forest.RootDomain,
		Old: forestRefOf(oldR), New: forestRefOf(newR),
		AddedDomains: []string{}, RemovedDomains: []string{}, Domains: []*Diff{},
	}
	d.ScoreDelta = round1(d.New.Score - d.Old.Score)
	d.LevelDelta = d.New.Level - d.Old.Level

	olds := map[string]*Report{}
	for _, r := range oldR.Domains {
		olds[strings.ToLower(r.Domain.DNSName)] = r
	}
	seen := map[string]bool{}
	for _, nr := range newR.Domains {
		key := strings.ToLower(nr.Domain.DNSName)
		seen[key] = true
		or := olds[key]
		if or == nil {
			d.AddedDomains = append(d.AddedDomains, nr.Domain.DNSName)
			continue
		}
		dd, err := Compare(or, nr, force)
		if err != nil {
			return nil, err
		}
		d.Domains = append(d.Domains, dd)
	}
	for _, or := range oldR.Domains {
		if !seen[strings.ToLower(or.Domain.DNSName)] {
			d.RemovedDomains = append(d.RemovedDomains, or.Domain.DNSName)
		}
	}
	return d, nil
}

// Regression : niveau de la forêt en baisse, domaine disparu, ou régression
// dans un domaine.
func (d *ForestDiff) Regression() bool {
	if d.LevelDelta < 0 || len(d.RemovedDomains) > 0 {
		return true
	}
	for _, dd := range d.Domains {
		if dd.Regression() {
			return true
		}
	}
	return false
}

// Totals renvoie les défauts apparus et les objets nouvellement en défaut,
// tous domaines confondus.
func (d *ForestDiff) Totals() (newFailures, newObjects int) {
	for _, dd := range d.Domains {
		newFailures += dd.Counts[ChangeNewFailure]
		newObjects += dd.NewObjects
	}
	return newFailures, newObjects
}

// WriteJSON écrit la comparaison, indentée.
func (d *ForestDiff) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// WriteFile écrit la comparaison JSON de façon atomique, réservé au compte courant.
func (d *ForestDiff) WriteFile(path string) error {
	return writeAtomic(path, ".rempart-diff-*.json", d.WriteJSON)
}

// WriteText écrit un résumé lisible : la forêt, puis chaque domaine.
func (d *ForestDiff) WriteText(w io.Writer) error {
	ew := &errWriter{w: w}
	ew.printf("Forêt %s : audit du %s comparé à celui du %s\n", d.Forest,
		d.New.CollectedAt.Local().Format("02/01/2006 15:04"), d.Old.CollectedAt.Local().Format("02/01/2006 15:04"))
	ew.printf("Score de la forêt %.0f -> %.0f (%s), niveau %d -> %d ; domaine le plus faible : %s -> %s",
		d.Old.Score, d.New.Score, signed(d.ScoreDelta), d.Old.Level, d.New.Level, orDash(d.Old.WeakestDomain), orDash(d.New.WeakestDomain))
	if d.Old.Indicative || d.New.Indicative {
		ew.printf(" (score indicatif d'un côté au moins)")
	}
	ew.printf("\n")
	if len(d.AddedDomains) > 0 {
		ew.printf("Domaine(s) analysé(s) en plus : %s\n", strings.Join(d.AddedDomains, ", "))
	}
	if len(d.RemovedDomains) > 0 {
		ew.printf("Domaine(s) qui ne sont plus analysés : %s\n", strings.Join(d.RemovedDomains, ", "))
	}
	if ew.err != nil {
		return ew.err
	}
	for _, dd := range d.Domains {
		ew.printf("\n══════ %s ══════\n", dd.Domain)
		if ew.err != nil {
			return ew.err
		}
		if err := dd.WriteText(w); err != nil {
			return err
		}
	}
	return ew.err
}
