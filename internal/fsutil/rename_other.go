// internal/fsutil/rename_other.go

//go:build !windows

package fsutil

import "os"

// rename : sous Unix, rename(2) remplace la destination de façon atomique même
// si elle est ouverte ; un refus est définitif (droits du dossier).
func rename(src, dst string) error { return os.Rename(src, dst) }

func retryable(error) bool { return false }
