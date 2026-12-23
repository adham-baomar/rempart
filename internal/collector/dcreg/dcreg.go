// internal/collector/dcreg/dcreg.go
//
// Durcissement des contrôleurs de domaine lu sur chaque DC (source
// rpc_dc_registry) :
//
//	HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters
//	    LDAPServerIntegrity (signature LDAP), LdapEnforceChannelBinding
//	HKLM\SYSTEM\CurrentControlSet\Control\Lsa
//	    LmCompatibilityLevel (LM et NTLMv1), NoLMHash, RunAsPPL
//	HKLM\SOFTWARE\Policies\Microsoft\Windows\System
//	    RunAsPPL (stratégie « Configure LSASS to run as a protected process »)
//	HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0
//	    NTLMMinClientSec, NTLMMinServerSec, RestrictSendingNTLMTraffic,
//	    AuditReceivingNTLMTraffic
//	HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters
//	    AuditNTLMInDomain, RestrictNTLMInDomain
//	HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters
//	    RequireSecuritySignature (signature SMB), EncryptData et
//	    RejectUnencryptedAccess (chiffrement SMB, v1.9)
//	HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters
//	HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation
//	    RequireEncryption (chiffrement exigé par le client SMB, v1.9)
//	HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters
//	    EnableCbacAndArmor, CbacAndArmorLevel (blindage Kerberos, v1.8)
//	HKLM\SYSTEM\CurrentControlSet\Services\Kdc
//	    StrongCertificateBindingEnforcement (mappage fort, KB5014754, v1.8)
//	HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel
//	    CertificateMappingMethods (ESC10, v1.8)
//	HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion
//	    CurrentBuildNumber, UBR (niveau de mise à jour, v1.8)
//	HKLM\SYSTEM\CurrentControlSet\Services\Spooler
//	    Start, et l'état du service par le gestionnaire de services
//
// Le registre est lu par le service Registre à distance (KEY_QUERY_VALUE),
// l'état du Spouleur par le gestionnaire de services (SC_MANAGER_CONNECT,
// SERVICE_QUERY_STATUS), avec l'identité de la session courante. Lecture
// seule. Le lecteur concret n'existe que sous Windows.
package dcreg

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Timeout borne la lecture d'un DC (RegConnectRegistry n'est pas annulable).
const Timeout = 30 * time.Second

// ErrUnsupported : lecture impossible sur ce système.
var ErrUnsupported = errors.New("lecture du registre des contrôleurs de domaine non prise en charge sur ce système (Windows requis)")

// Reader lit les valeurs suivies sur un DC.
type Reader interface {
	Read(host string) (*model.DCRegistry, error)
}

// Collect lit chaque DC (ordinateurs portant SERVER_TRUST_ACCOUNT, nom DNS
// connu). Un DC injoignable reçoit Error sans interrompre les autres ; ok
// vaut faux si aucun n'a pu être lu.
func Collect(ctx context.Context, r Reader, computers []model.Computer) (out []model.DCRegistry, ok bool, warnings []string, err error) {
	if r == nil {
		return nil, false, nil, ErrUnsupported
	}
	read, failed := 0, 0
	for _, c := range computers {
		if !c.IsDomainController() || !c.Enabled {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, false, warnings, err
		}
		host := strings.TrimSpace(c.DNSHostName)
		if host == "" {
			warnings = append(warnings, fmt.Sprintf("DC %s : nom DNS inconnu, registre non lu", c.SAMAccountName))
			continue
		}
		reg, err := readWithTimeout(ctx, r, host)
		if err != nil {
			if errors.Is(err, ErrUnsupported) {
				return nil, false, warnings, err
			}
			if ctx.Err() != nil {
				return nil, false, warnings, ctx.Err()
			}
			out = append(out, model.DCRegistry{Host: host, Account: c.SAMAccountName, Error: err.Error()})
			warnings = append(warnings, fmt.Sprintf("DC %s : registre illisible : %v", host, err))
			failed++
			continue
		}
		reg.Host, reg.Account = host, c.SAMAccountName
		if reg.SpoolerError != "" {
			warnings = append(warnings, fmt.Sprintf("DC %s : état du Spouleur illisible : %s", host, reg.SpoolerError))
		}
		out = append(out, *reg)
		read++
	}
	if read == 0 && failed > 0 {
		return out, false, warnings, fmt.Errorf("aucun registre de DC lisible (%d échec(s))", failed)
	}
	return out, read > 0, warnings, nil
}

func readWithTimeout(ctx context.Context, r Reader, host string) (*model.DCRegistry, error) {
	type result struct {
		reg *model.DCRegistry
		err error
	}
	ch := make(chan result, 1)
	go func() {
		reg, err := r.Read(host)
		ch <- result{reg, err}
	}()
	t := time.NewTimer(Timeout)
	defer t.Stop()
	select {
	case res := <-ch:
		if res.err == nil && res.reg == nil {
			return nil, errors.New("aucune donnée")
		}
		return res.reg, res.err
	case <-t.C:
		return nil, fmt.Errorf("délai de %s dépassé", Timeout)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
