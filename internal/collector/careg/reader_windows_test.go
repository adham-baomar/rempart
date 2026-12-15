// internal/collector/careg/reader_windows_test.go
//
// Lecteur natif. Sans variable d'environnement : connexion au registre de la
// machine locale (ignorée si le service Registre à distance est arrêté) et
// erreur attendue pour une autorité inexistante. Avec
// RMP_TEST_CA=hôte|NomAutorité : lecture réelle de cette autorité.

//go:build windows

package careg

import (
	"os"
	"strings"
	"testing"

	"github.com/adham75/rempart/internal/winsec"
)

func TestNativeReaderLocal(t *testing.T) {
	host, _ := os.Hostname()
	k, err := connect(host)
	if err != nil {
		t.Skipf("registre à distance indisponible sur %s : %v", host, err)
	}
	k.Close()
	if _, err := NativeReader().Read(host, "Rempart-Autorite-Inexistante"); err == nil {
		t.Error("une autorité inexistante doit renvoyer une erreur")
	}
}

func TestNativeReaderCA(t *testing.T) {
	spec := os.Getenv("RMP_TEST_CA")
	host, ca, ok := strings.Cut(spec, "|")
	if !ok {
		t.Skip("RMP_TEST_CA non défini (format : hôte|NomAutorité)")
	}
	reg, err := NativeReader().Read(host, ca)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("module %s, EditFlags 0x%08x, RequestDisposition 0x%x, InterfaceFlags 0x%x, extensions désactivées %v, restrictions d'agent %d octets, erreur %q",
		reg.ActivePolicy, reg.EditFlags, reg.RequestDisposition, reg.InterfaceFlags, reg.DisableExtensionList, len(reg.EnrollmentAgentRights), reg.Error)
	desc, err := winsec.ParseSecurityDescriptor(reg.Security)
	if err != nil {
		t.Fatalf("Security : %v", err)
	}
	t.Logf("Security : %s", desc.String())
}
