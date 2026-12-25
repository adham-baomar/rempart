// internal/collector/dcreg/reader_windows.go
//
// Lecteur Windows : RegConnectRegistryW vers HKEY_LOCAL_MACHINE du DC
// (KEY_QUERY_VALUE), et OpenSCManagerW/OpenServiceW avec les droits minimaux
// pour l'état du Spouleur.

//go:build windows

package dcreg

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

// NativeReader renvoie le lecteur du système.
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

// dword lit une valeur DWORD ; nil si la clé ou la valeur est absente.
func dword(hklm registry.Key, path, name string) (*uint32, error) {
	k, err := registry.OpenKey(hklm, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf(`%s : %w`, path, err)
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf(`%s\%s : %w`, path, name, err)
	}
	u := uint32(v)
	return &u, nil
}

// str lit une valeur REG_SZ ; "" si la clé ou la valeur est absente.
func str(hklm registry.Key, path, name string) (string, error) {
	k, err := registry.OpenKey(hklm, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf(`%s : %w`, path, err)
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf(`%s\%s : %w`, path, name, err)
	}
	return strings.TrimSpace(v), nil
}

// valueCount compte les valeurs d'une clé ; 0 si la clé est absente.
func valueCount(hklm registry.Key, path string) (int, error) {
	k, err := registry.OpenKey(hklm, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf(`%s : %w`, path, err)
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return 0, fmt.Errorf(`%s : %w`, path, err)
	}
	return len(names), nil
}

func (winReader) Read(host string) (*model.DCRegistry, error) {
	hklm, err := connect(host)
	if err != nil {
		return nil, err
	}
	defer hklm.Close()
	out := &model.DCRegistry{}
	for _, v := range []struct {
		path, name string
		dst        **uint32
	}{
		{model.RegNTDSParameters, model.ValLDAPIntegrity, &out.LDAPServerIntegrity},
		{model.RegNTDSParameters, model.ValLDAPCBT, &out.LdapEnforceChannelBinding},
		{model.RegLsa, model.ValLmCompat, &out.LmCompatibilityLevel},
		{model.RegLanManServer, model.ValSMBRequireSign, &out.SMBRequireSignature},
		{model.RegLanManServer, model.ValSMBEncryptData, &out.SMBEncryptData},
		{model.RegLanManServer, model.ValSMBRejectUnencrypted, &out.SMBRejectUnencrypted},
		{model.RegLanManWorkstation, model.ValSMBRequireEncryption, &out.SMBClientRequireEncryption},
		{model.RegPolicyLanManWorkstation, model.ValSMBRequireEncryption, &out.SMBClientRequireEncPolicy},
		{model.RegSpooler, model.ValServiceStart, &out.SpoolerStart},
		{model.RegLanManServer, model.ValSMB1, &out.SMB1},
		{model.RegWDigest, model.ValUseLogonCredential, &out.WDigestUseLogonCredential},
		{model.RegLsa, model.ValNoLMHash, &out.NoLMHash},
		{model.RegMSV10, model.ValNTLMMinClientSec, &out.NTLMMinClientSec},
		{model.RegMSV10, model.ValNTLMMinServerSec, &out.NTLMMinServerSec},
		{model.RegMSV10, model.ValRestrictSendingNTLM, &out.RestrictSendingNTLM},
		{model.RegMSV10, model.ValAuditReceivingNTLM, &out.AuditReceivingNTLM},
		{model.RegNetlogonParameters, model.ValAuditNTLMInDomain, &out.AuditNTLMInDomain},
		{model.RegNetlogonParameters, model.ValRestrictNTLMInDomain, &out.RestrictNTLMInDomain},
		{model.RegLsa, model.ValRunAsPPL, &out.RunAsPPL},
		{model.RegPolicySystem, model.ValRunAsPPL, &out.RunAsPPLPolicy},
		{model.RegKDCPolicy, model.ValEnableCbacAndArmor, &out.KDCEnableCbacAndArmor},
		{model.RegKDCPolicy, model.ValCbacAndArmorLevel, &out.KDCCbacAndArmorLevel},
		{model.RegKdc, model.ValStrongCertBinding, &out.StrongCertBinding},
		{model.RegSchannel, model.ValCertificateMappingMethods, &out.CertificateMappingMethods},
		{model.RegWindowsNTCurrentVersion, model.ValUBR, &out.UBR},
		{model.RegEventLogSecurity, model.ValMaxSize, &out.SecLogMaxSize},
		{model.RegPolicyEventLogSecurity, model.ValMaxSize, &out.SecLogMaxSizePolicy},
		{model.RegEventLogSecurity, model.ValRetention, &out.SecLogRetention},
		{model.RegPolicyAudit, model.ValCmdLineAudit, &out.CmdLineAudit},
		{model.RegPolicyScriptBlock, model.ValScriptBlockLogging, &out.ScriptBlockLogging},
	} {
		p, err := dword(hklm, v.path, v.name)
		if err != nil {
			return nil, err
		}
		*v.dst = p
	}
	if out.EventForwarding, err = valueCount(hklm, model.RegPolicySubscription); err != nil {
		return nil, err
	}
	out.LogsRead, out.LegacyRead = true, true
	if out.BuildNumber, err = str(hklm, model.RegWindowsNTCurrentVersion, model.ValCurrentBuildNumber); err != nil {
		return nil, err
	}
	out.RPCFilters, out.RPCFiltersRead, out.RPCFiltersError = rpcFilters(hklm)
	if out.SpoolerStart != nil {
		out.SpoolerState, err = spoolerState(host)
		if err != nil {
			out.SpoolerError = err.Error()
		}
	}
	return out, nil
}

// rpcFilters décode les filtres RPC persistants qui visent une interface de
// coercition. Une clé absente (aucun filtre) est une lecture réussie ; un
// refus d'accès ou une autre erreur laisse l'état des filtres inconnu.
func rpcFilters(hklm registry.Key) (filters []model.RPCFilter, read bool, errText string) {
	k, err := registry.OpenKey(hklm, model.RegBFEFilters, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, true, ""
	}
	if err != nil {
		return nil, false, err.Error()
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, false, err.Error()
	}
	for _, n := range names {
		blob, typ, err := k.GetBinaryValue(n)
		if err != nil || typ != registry.BINARY {
			continue
		}
		if f, ok := ParseRPCFilter(n, blob, CoercionInterfaces()); ok && len(f.Interfaces) > 0 {
			filters = append(filters, f)
		}
	}
	return filters, true, ""
}

// spoolerState interroge le gestionnaire de services du DC.
func spoolerState(host string) (string, error) {
	h, err := syscall.UTF16PtrFromString(`\\` + strings.TrimLeft(host, `\`))
	if err != nil {
		return "", err
	}
	scm, err := windows.OpenSCManager(h, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return "", fmt.Errorf("gestionnaire de services : %w", err)
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := syscall.UTF16PtrFromString(model.SpoolerService)
	svc, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return model.SpoolerStateStopped, nil
	}
	if err != nil {
		return "", fmt.Errorf("service Spooler : %w", err)
	}
	defer windows.CloseServiceHandle(svc)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &st); err != nil {
		return "", fmt.Errorf("état du service Spooler : %w", err)
	}
	if st.CurrentState == windows.SERVICE_STOPPED {
		return model.SpoolerStateStopped, nil
	}
	return model.SpoolerStateRunning, nil
}
