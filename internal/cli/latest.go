// internal/cli/latest.go
//
// « latest » à la place d'un snapshot : le plus récent du dossier courant,
// d'après la date écrite dans son nom (une copie change la date du fichier,
// pas son nom). Le fichier retenu est toujours affiché.

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
)

const latestArg = "latest"

// snapshotName : noms donnés par « collect » sans -o.
var snapshotName = regexp.MustCompile(`^rempart-(.+)-(\d{8}-\d{6})\.json(\.age)?$`)

// resolve remplace « latest » par le nom du snapshot le plus récent. Un fichier
// réellement nommé « latest » l'emporte.
func (o *inputOpener) resolve(path string) (string, error) {
	if path != latestArg {
		return path, nil
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		return path, err
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		return "", fmt.Errorf("lecture du dossier courant : %w", err)
	}
	var best, bestDate, bestScope string
	scopes := map[string]bool{}
	for _, e := range entries {
		m := snapshotName.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		scopes[m[1]] = true
		if m[2] > bestDate {
			best, bestScope, bestDate = e.Name(), m[1], m[2]
		}
	}
	if best == "" {
		return "", newUsageError("latest : aucun snapshot « rempart-<domaine>-<date>.json » dans le dossier courant")
	}
	if o.notice != nil {
		fmt.Fprintf(o.notice, "latest : %s\n", best)
		if len(scopes) > 1 {
			fmt.Fprintf(o.notice, "latest : attention, le dossier contient des snapshots de %d périmètres ; %s retenu\n", len(scopes), bestScope)
		}
	}
	return best, nil
}
