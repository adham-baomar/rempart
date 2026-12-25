// internal/fsutil/private_other.go

//go:build !windows

package fsutil

import "os"

// CanRestrict : sous Unix le mode 0600 suffit.
func CanRestrict(string) (bool, error) { return true, nil }

func createTemp(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }

func openPrivate(path string, flag int) (*os.File, error) { return os.OpenFile(path, flag, 0o600) }
