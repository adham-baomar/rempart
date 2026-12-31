// internal/app/open.go
//
// Lecture des snapshots, chiffrés ou non, et « latest ».
package app

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"filippo.io/age"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/snapcrypt"
)

// Latest désigne, à la place d'un chemin, le snapshot le plus récent.
const Latest = "latest"

// snapshotName : noms donnés par « collect » sans -o.
var snapshotName = regexp.MustCompile(`^rempart-(.+)-(\d{8}-\d{6})\.json(\.age)?$`)

// Opener lit les snapshots. La clé privée n'est ouverte (et sa phrase de passe
// demandée) qu'une fois, au premier fichier chiffré.
type Opener struct {
	// Identity : fichier de clé privée des snapshots chiffrés.
	Identity string
	// Passphrase donne la phrase de passe de cette clé, si elle est protégée.
	Passphrase func() (string, error)
	// Notice reçoit le nom retenu pour « latest » (facultatif).
	Notice io.Writer
	ids    []age.Identity
	// Read : empreinte de chaque fichier lu, dans l'ordre.
	Read []report.InputFile
}

// Resolve remplace « latest » par le nom du snapshot le plus récent du dossier
// courant, d'après la date écrite dans son nom (une copie change la date du
// fichier, pas son nom). Un fichier réellement nommé « latest » l'emporte.
func (o *Opener) Resolve(path string) (string, error) {
	if path != Latest {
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
		return "", Invalid("latest : aucun snapshot « rempart-<domaine>-<date>.json » dans le dossier courant")
	}
	if o.Notice != nil {
		fmt.Fprintf(o.Notice, "latest : %s\n", best)
		if len(scopes) > 1 {
			fmt.Fprintf(o.Notice, "latest : attention, le dossier contient des snapshots de %d périmètres ; %s retenu\n", len(scopes), bestScope)
		}
	}
	return best, nil
}

// Open lit un snapshot (domaine seul ou forêt) et note son empreinte.
func (o *Opener) Open(path string) (model.Input, error) {
	path, err := o.Resolve(path)
	if err != nil {
		return model.Input{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return model.Input{}, Invalid("snapshot illisible : %v", err)
	}
	defer f.Close()
	// L'empreinte porte sur le fichier tel qu'il est sur le disque (chiffré ou
	// non) : sha256sum et Get-FileHash la recalculent.
	sum := sha256.New()
	br := bufio.NewReader(io.TeeReader(f, sum))
	var r io.Reader = br
	encrypted := false
	if snapcrypt.IsEncrypted(br) {
		encrypted = true
		if o.Identity == "" {
			return model.Input{}, Invalid("%s est chiffré : indiquer la clé privée avec --identity", path)
		}
		if o.ids == nil {
			if o.ids, err = snapcrypt.Identities(o.Identity, o.Passphrase); err != nil {
				return model.Input{}, Invalid("%v", err)
			}
		}
		if r, err = snapcrypt.Decrypt(br, o.ids); err != nil {
			return model.Input{}, Invalid("%s : %v", path, err)
		}
	}
	in, err := model.ReadInput(r)
	if err != nil {
		return in, err
	}
	// Ce que le décodeur n'a pas consommé entre aussi dans l'empreinte.
	if _, err := io.Copy(io.Discard, br); err != nil {
		return model.Input{}, fmt.Errorf("%s : %w", path, err)
	}
	o.Read = append(o.Read, report.InputFile{Name: filepath.Base(path), SHA256: hex.EncodeToString(sum.Sum(nil)), Encrypted: encrypted})
	return in, nil
}
