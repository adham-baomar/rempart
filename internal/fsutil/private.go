// internal/fsutil/private.go

package fsutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
)

// Les fichiers de Rempart (snapshots, rapports, clés, journaux) décrivent les
// faiblesses du domaine : ils sont créés pour le seul compte courant. Sous Unix,
// par le mode 0600. Sous Windows, où ce mode n'a pas d'effet sur les ACL, par un
// descripteur de sécurité posé à la création (voir private_windows.go).

var inherit atomic.Bool

// SetInheritPermissions rend aux nouveaux fichiers les droits du dossier
// (Windows), par exemple pour un dossier d'audit partagé par une équipe.
func SetInheritPermissions(v bool) { inherit.Store(v) }

// InheritPermissions indique si la restriction au compte courant est levée.
func InheritPermissions() bool { return inherit.Load() }

// CreateTemp est os.CreateTemp pour un fichier réservé au compte courant.
func CreateTemp(dir, pattern string) (*os.File, error) {
	warnUnrestricted(dir, pattern)
	return createTemp(dir, pattern)
}

// CreateNew crée path, réservé au compte courant ; échoue s'il existe.
func CreateNew(path string) (*os.File, error) {
	warnUnrestricted(filepath.Dir(path), filepath.Base(path))
	return openPrivate(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
}

// OpenAppend ouvre path en ajout. Un fichier créé ici est réservé au compte
// courant ; un fichier existant garde ses droits.
func OpenAppend(path string) (*os.File, error) {
	return openPrivate(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND)
}

// WriteAtomic écrit dans un fichier temporaire du même dossier puis le renomme :
// un lecteur ne voit jamais de fichier partiel, une erreur laisse l'éventuel
// fichier précédent intact, et le fichier remplacé prend les nouveaux droits.
func WriteAtomic(path, pattern string, write func(io.Writer) error) error {
	tmp, err := CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return fmt.Errorf("création du fichier temporaire : %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // sans effet après le renommage
	if err := write(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return Replace(tmp.Name(), path)
}

// WriteFile remplace os.WriteFile pour un fichier réservé au compte courant.
func WriteFile(path string, data []byte) error {
	// NUL, /dev/null, /dev/stdout : rien à créer ni à renommer.
	if st, err := os.Stat(path); err == nil && !st.Mode().IsRegular() && st.Mode()&fs.ModeDir == 0 {
		return os.WriteFile(path, data, 0o600)
	}
	return WriteAtomic(path, ".rempart-*.tmp", func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// warnUnrestricted signale un volume sans ACL (FAT32, exFAT) : le fichier y
// sera lisible par quiconque lit le volume.
func warnUnrestricted(dir, name string) {
	if inherit.Load() {
		return
	}
	if ok, err := CanRestrict(dir); err == nil && !ok {
		slog.Warn("volume sans droits d'accès (FAT32, exFAT) : le fichier ne peut pas être réservé au compte courant",
			"dossier", dir, "fichier", name)
	}
}
