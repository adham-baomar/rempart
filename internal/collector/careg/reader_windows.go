// internal/collector/careg/reader_windows.go
//
// Lecteur Windows : RegConnectRegistryW vers HKEY_LOCAL_MACHINE du serveur
// d'autorité (service Registre à distance, identité de la session courante),
// puis lecture des valeurs avec KEY_QUERY_VALUE uniquement.

//go:build windows

package careg

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/adham-baomar/rempart/internal/model"
)

var procRegConnectRegistryW = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegConnectRegistryW")

// NativeReader renvoie le lecteur du système, ou nil s'il n'y en a pas.
func NativeReader() Reader { return winReader{} }

type winReader struct{}

func connect(host string) (registry.Key, error) {
	name, err := syscall.UTF16PtrFromString(`\\` + strings.TrimLeft(host, `\`))
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	r, _, _ := procRegConnectRegistryW.Call(uintptr(unsafe.Pointer(name)), uintptr(registry.LOCAL_MACHINE), uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		return 0, fmt.Errorf("connexion au registre distant : %w", syscall.Errno(r))
	}
	return registry.Key(h), nil
}

func (winReader) Read(host, caName string) (*model.CARegistry, error) {
	hklm, err := connect(host)
	if err != nil {
		return nil, err
	}
	defer hklm.Close()

	cfgPath := ConfigurationKey + `\` + caName
	cfg, err := registry.OpenKey(hklm, cfgPath, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", cfgPath, err)
	}
	defer cfg.Close()

	out := &model.CARegistry{}
	var missing []string
	if v, _, err := cfg.GetIntegerValue("InterfaceFlags"); err == nil {
		out.InterfaceFlags = uint32(v)
	} else if !errors.Is(err, registry.ErrNotExist) {
		return nil, fmt.Errorf("InterfaceFlags : %w", err)
	}
	if v, _, err := cfg.GetBinaryValue("Security"); err == nil {
		out.Security = v
	} else {
		missing = append(missing, "Security")
	}
	if v, _, err := cfg.GetBinaryValue("EnrollmentAgentRights"); err == nil {
		out.EnrollmentAgentRights = v
	}
	// Valeurs facultatives : absentes, elles valent leur défaut Windows (0 pour
	// RoleSeparationEnabled et AuditFilter).
	if v, _, err := cfg.GetIntegerValue("RoleSeparationEnabled"); err == nil {
		out.RoleSeparationEnabled = uint32(v)
	}
	if v, _, err := cfg.GetIntegerValue("AuditFilter"); err == nil {
		out.AuditFilter = uint32(v)
	}
	if v, _, err := cfg.GetStringValue("CRLPeriod"); err == nil {
		out.CRLPeriod = v
	}
	if v, _, err := cfg.GetIntegerValue("CRLPeriodUnits"); err == nil {
		out.CRLPeriodUnits = uint32(v)
	}
	if v, _, err := cfg.GetStringValue("CRLDeltaPeriod"); err == nil {
		out.CRLDeltaPeriod = v
	}
	if v, _, err := cfg.GetIntegerValue("CRLDeltaPeriodUnits"); err == nil {
		out.CRLDeltaPeriodUnits = uint32(v)
	}
	if v, _, err := cfg.GetStringsValue("CRLPublicationURLs"); err == nil {
		out.CRLPublicationURLs = v
	}
	if v, _, err := cfg.GetStringsValue("CACertPublicationURLs"); err == nil {
		out.CACertPublicationURLs = v
	}
	out.Extended = true

	pm, err := registry.OpenKey(hklm, cfgPath+`\PolicyModules`, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("PolicyModules : %w", err)
	}
	active, _, err := pm.GetStringValue("Active")
	pm.Close()
	if err != nil || strings.TrimSpace(active) == "" {
		active = DefaultPolicy
	}
	out.ActivePolicy = active

	pol, err := registry.OpenKey(hklm, cfgPath+`\PolicyModules\`+active, registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("module de stratégie %s : %w", active, err)
	}
	defer pol.Close()
	if v, _, err := pol.GetIntegerValue("EditFlags"); err == nil {
		out.EditFlags = uint32(v)
	} else {
		missing = append(missing, "EditFlags")
	}
	if v, _, err := pol.GetIntegerValue("RequestDisposition"); err == nil {
		out.RequestDisposition = uint32(v)
	}
	if v, _, err := pol.GetStringsValue("DisableExtensionList"); err == nil {
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out.DisableExtensionList = append(out.DisableExtensionList, s)
			}
		}
	}
	if len(missing) > 0 {
		out.Error = "valeurs absentes : " + strings.Join(missing, ", ")
	}
	return out, nil
}
