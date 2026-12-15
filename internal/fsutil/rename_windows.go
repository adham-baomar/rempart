// internal/fsutil/rename_windows.go

//go:build windows

package fsutil

import (
	"errors"
	"os"
	"syscall"
)

// Codes Win32 renvoyés quand un autre processus a ouvert le fichier de
// destination sans FILE_SHARE_DELETE (winerror.h).
const (
	errorAccessDenied     syscall.Errno = 5
	errorSharingViolation syscall.Errno = 32
	errorLockViolation    syscall.Errno = 33
)

// rename s'appuie sur os.Rename, qui appelle MoveFileEx avec
// MOVEFILE_REPLACE_EXISTING : le remplacement est atomique sur NTFS.
func rename(src, dst string) error { return os.Rename(src, dst) }

func retryable(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errorAccessDenied, errorSharingViolation, errorLockViolation:
			return true
		}
	}
	return isPermission(err)
}
