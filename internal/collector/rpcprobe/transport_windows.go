// internal/collector/rpcprobe/transport_windows.go
//
// Transport Windows : CreateFileW sur \\hôte\pipe\nom (lecture et écriture
// du canal, sans création ni modification de fichier), mode message, une
// écriture puis une lecture.

//go:build windows

package rpcprobe

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// NativeTransport renvoie le transport du système.
func NativeTransport() Transport { return winTransport{} }

type winTransport struct{}

func (winTransport) Exchange(host, pipe string, request []byte) ([]byte, error) {
	path := `\\` + strings.TrimLeft(host, `\`) + `\pipe\` + pipe
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return nil, ErrPipeAbsent
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, ErrAccessDenied
	case err != nil:
		return nil, fmt.Errorf("ouverture de %s : %w", path, err)
	}
	defer windows.CloseHandle(h)
	mode := uint32(windows.PIPE_READMODE_MESSAGE)
	if err := windows.SetNamedPipeHandleState(h, &mode, nil, nil); err != nil {
		return nil, fmt.Errorf("mode message sur %s : %w", path, err)
	}
	var n uint32
	if err := windows.WriteFile(h, request, &n, nil); err != nil {
		return nil, fmt.Errorf("écriture sur %s : %w", path, err)
	}
	buf := make([]byte, maxFrag)
	if err := windows.ReadFile(h, buf, &n, nil); err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil, fmt.Errorf("lecture sur %s : %w", path, err)
	}
	return buf[:n], nil
}
