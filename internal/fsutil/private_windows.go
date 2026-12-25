// internal/fsutil/private_windows.go

//go:build windows

package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateSDDL : propriétaire = compte courant, DACL protégée (« P » : aucune
// ACE héritée du dossier) avec une seule ACE, contrôle total pour ce compte.
// Les administrateurs gardent la possibilité de s'approprier le fichier, comme
// root sous Unix.
func privateSDDL() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("lecture du compte courant : %w", err)
	}
	sid := user.User.Sid.String()
	return "O:" + sid + "D:P(A;;FA;;;" + sid + ")", nil
}

// openPrivate ouvre path avec CreateFileW. Le descripteur de sécurité est
// appliqué par le système à la création même : le fichier n'existe à aucun
// moment avec les droits du dossier. Il est ignoré si le fichier existe déjà,
// et suit le fichier lors d'un renommage sur le même volume.
func openPrivate(path string, flag int) (*os.File, error) {
	if InheritPermissions() {
		return os.OpenFile(path, flag, 0o600)
	}
	fail := func(err error) (*os.File, error) {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	name, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return fail(err)
	}
	sddl, err := privateSDDL()
	if err != nil {
		return fail(err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fail(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))

	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE)
	if flag&os.O_APPEND != 0 {
		// FILE_APPEND_DATA sans FILE_WRITE_DATA : chaque écriture va à la fin.
		access = windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.SYNCHRONIZE
	}
	disposition := uint32(windows.OPEN_ALWAYS)
	if flag&os.O_EXCL != 0 {
		disposition = windows.CREATE_NEW
	}
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		sa, disposition, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fail(err)
	}
	return os.NewFile(uintptr(h), path), nil
}

// createTemp reproduit os.CreateTemp avec openPrivate.
func createTemp(dir, pattern string) (*os.File, error) {
	if InheritPermissions() {
		return os.CreateTemp(dir, pattern)
	}
	if dir == "" {
		dir = os.TempDir()
	}
	prefix, suffix, _ := strings.Cut(pattern, "*")
	var b [8]byte
	for attempt := 0; ; attempt++ {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		f, err := openPrivate(filepath.Join(dir, prefix+hex.EncodeToString(b[:])+suffix), os.O_RDWR|os.O_CREATE|os.O_EXCL)
		if attempt < 100 && errors.Is(err, fs.ErrExist) {
			continue
		}
		return f, err
	}
}

// longPath préfixe les chemins qui dépassent MAX_PATH, comme le fait le
// paquet os.
func longPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil || len(abs) < 248 || strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(abs, `\\.\`) {
		return path
	}
	if unc, ok := strings.CutPrefix(abs, `\\`); ok {
		return `\\?\UNC\` + unc
	}
	return `\\?\` + abs
}

// CanRestrict indique si le volume de dir conserve des ACL (NTFS, ReFS, partage
// SMB d'un tel volume). FAT32 et exFAT ignorent le descripteur sans erreur.
func CanRestrict(dir string) (bool, error) {
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	p, err := windows.UTF16PtrFromString(longPath(abs))
	if err != nil {
		return false, err
	}
	root := make([]uint16, len(abs)+windows.MAX_PATH)
	if err := windows.GetVolumePathName(p, &root[0], uint32(len(root))); err != nil {
		return false, fmt.Errorf("volume de %s : %w", dir, err)
	}
	var flags uint32
	if err := windows.GetVolumeInformation(&root[0], nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return false, fmt.Errorf("volume de %s : %w", dir, err)
	}
	return flags&windows.FILE_PERSISTENT_ACLS != 0, nil
}
