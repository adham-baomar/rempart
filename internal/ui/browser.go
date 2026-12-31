// internal/ui/browser.go
//
// Ouverture du navigateur par défaut.
package ui

import (
	"os/exec"
	"runtime"
)

// OpenBrowser demande au système d'ouvrir l'adresse.
func OpenBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url) // #nosec G204 -- programme fixe, adresse construite par le serveur
	case "darwin":
		cmd = exec.Command("open", url) // #nosec G204 -- idem
	default:
		cmd = exec.Command("xdg-open", url) // #nosec G204 -- idem
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
