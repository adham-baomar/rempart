// internal/ui/files.go
//
// Dossier de travail : ce que l'interface peut lire. Seuls des fichiers
// ordinaires, désignés par leur nom, sont acceptés ; ni chemin ni lien.
package ui

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
)

var snapshotName = regexp.MustCompile(`^rempart-.+-\d{8}-\d{6}\.json(\.age)?$`)

type fileInfo struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

type fileList struct {
	Dir        string     `json:"dir"`
	Snapshots  []fileInfo `json:"snapshots"`
	Exceptions []fileInfo `json:"exceptions"`
	Emergency  []string   `json:"emergency"`
}

// list classe les fichiers du dossier : les snapshots nommés par « collect »
// d'abord, puis les autres JSON, les plus récents en tête.
func (s *Server) list() (fileList, error) {
	out := fileList{Dir: s.opts.Dir, Snapshots: []fileInfo{}, Exceptions: []fileInfo{}, Emergency: s.opts.Emergency}
	entries, err := os.ReadDir(s.opts.Dir)
	if err != nil {
		return out, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue // fichier disparu entre-temps
		}
		f := fileInfo{Name: e.Name(), Size: info.Size(), Modified: info.ModTime()}
		lower := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".json.age"):
			// Les rapports exportés par l'interface ne sont pas des snapshots.
			if !strings.HasPrefix(lower, reportPrefix) {
				out.Snapshots = append(out.Snapshots, f)
			}
		case strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml"):
			out.Exceptions = append(out.Exceptions, f)
		}
	}
	sort.SliceStable(out.Snapshots, func(i, j int) bool {
		a, b := out.Snapshots[i], out.Snapshots[j]
		if x, y := snapshotName.MatchString(a.Name), snapshotName.MatchString(b.Name); x != y {
			return x
		}
		return a.Modified.After(b.Modified)
	})
	return out, nil
}

// path rend le chemin d'un fichier du dossier de travail désigné par son nom.
func (s *Server) path(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) || name == "." || name == ".." {
		return "", svc.Invalid("nom de fichier refusé : %q", name)
	}
	p := filepath.Join(s.opts.Dir, name)
	st, err := os.Lstat(p) // #nosec G703 -- nom simple vérifié ci-dessus, sans séparateur ni lecteur
	if err != nil || !st.Mode().IsRegular() {
		return "", svc.Invalid("fichier introuvable dans le dossier de travail : %s", name)
	}
	return p, nil
}
