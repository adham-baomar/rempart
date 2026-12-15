// internal/fsutil/rename.go

// Package fsutil regroupe les opérations sur fichiers communes à la collecte et
// aux rapports.
package fsutil

import (
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// Délais d'attente de Replace sous Windows : un antivirus, l'indexation ou un
// aperçu de l'Explorateur ouvrent brièvement les fichiers qui viennent d'être
// écrits, ce qui fait échouer le remplacement par « Access is denied ».
// 8 essais espacés de 25 ms à 400 ms : environ 1,6 s d'attente au plus.
const (
	replaceAttempts  = 8
	replaceFirstWait = 25 * time.Millisecond
	replaceMaxWait   = 400 * time.Millisecond
)

// Replace renomme src en dst en remplaçant dst s'il existe. Le remplacement est
// atomique : un lecteur voit l'ancien fichier ou le nouveau, jamais un fichier
// partiel, et en cas d'échec dst est laissé intact. Sous Windows, les refus
// temporaires dus à un autre programme qui a ouvert dst sont retentés.
func Replace(src, dst string) error {
	wait := replaceFirstWait
	var err error
	for attempt := 1; ; attempt++ {
		err = rename(src, dst)
		if err == nil || !retryable(err) || attempt == replaceAttempts {
			break
		}
		time.Sleep(wait)
		wait = min(2*wait, replaceMaxWait)
	}
	if err != nil && retryable(err) {
		return fmt.Errorf("%w (le fichier est peut-être ouvert dans un autre programme : le fermer ou choisir un autre nom)", err)
	}
	return err
}

// isPermission est partagé par les variantes de retryable.
func isPermission(err error) bool {
	return errors.Is(err, fs.ErrPermission)
}
