// internal/collector/sysvol/reader_windows.go
//
// Lecteur SYSVOL Windows : parcours du partage par os.DirFS et lecture du
// descripteur de chaque entrée par GetNamedSecurityInfo (SE_FILE_OBJECT,
// OWNER|GROUP|DACL), avec l'identité de la session courante (Kerberos via
// SSPI). Seul READ_CONTROL est demandé : aucune ouverture en écriture.

//go:build windows

package sysvol

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// NativeReader renvoie le lecteur du système, ou nil s'il n'y en a pas.
func NativeReader() Reader { return winReader{} }

type winReader struct{}

func (winReader) Open(unc string) (fs.FS, error) {
	if _, err := os.Stat(unc); err != nil {
		return nil, err
	}
	return os.DirFS(unc), nil
}

func (winReader) SecurityDescriptor(unc, rel string) ([]byte, error) {
	p := unc
	if rel != "." && rel != "" {
		p = strings.TrimRight(unc, `\`) + `\` + filepath.FromSlash(rel)
	}
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	if sd == nil {
		return nil, errors.New("aucun descripteur de sécurité")
	}
	n := sd.Length()
	if n == 0 {
		return nil, errors.New("descripteur de sécurité vide")
	}
	// sd est auto-relatif et alloué sur le tas Go : copie de ses n octets.
	return append([]byte(nil), unsafe.Slice((*byte)(unsafe.Pointer(sd)), n)...), nil
}
