// internal/collector/careg/careg.go
//
// Lecture de la configuration des autorités de certification d'entreprise
// dans leur registre (source rpc_registry), par le service Registre à
// distance de chaque serveur d'autorité :
//
//	HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>
//	    InterfaceFlags, Security, EnrollmentAgentRights
//	    PolicyModules\Active -> PolicyModules\<module actif>
//	        EditFlags, RequestDisposition, DisableExtensionList
//
// Ces valeurs portent ESC6 (SAN fourni par le demandeur), ESC7 (droits
// ManageCA / ManageCertificates), ESC11 (RPC non chiffré) et ESC16 (extension
// de sécurité désactivée). La lecture est en lecture seule (KEY_QUERY_VALUE).
//
// Le lecteur concret dépend du système : sous Windows, RegConnectRegistry avec
// l'identité de la session courante ; ailleurs, ErrUnsupported.
package careg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Timeout borne la lecture d'une autorité (RegConnectRegistry n'est pas
// annulable et peut attendre longtemps un serveur injoignable).
const Timeout = 30 * time.Second

// ConfigurationKey est la clé de configuration des autorités.
const ConfigurationKey = `SYSTEM\CurrentControlSet\Services\CertSvc\Configuration`

// DefaultPolicy est le module de stratégie de Microsoft.
const DefaultPolicy = "CertificateAuthority_MicrosoftDefault.Policy"

// ErrUnsupported : lecture du registre distant impossible sur ce système.
var ErrUnsupported = errors.New("lecture du registre des autorités non prise en charge sur ce système (Windows requis)")

// Reader lit la configuration d'une autorité.
type Reader interface {
	Read(host, caName string) (*model.CARegistry, error)
}

// Collect lit le registre de chaque autorité et le range dans es[i].Registry.
// Une autorité injoignable reçoit Registry.Error sans interrompre les autres ;
// ok vaut faux si aucune n'a pu être lue.
func Collect(ctx context.Context, r Reader, es []model.EnrollmentService) (ok bool, warnings []string, err error) {
	if r == nil {
		return false, nil, ErrUnsupported
	}
	read, failed := 0, 0
	for i := range es {
		if err := ctx.Err(); err != nil {
			return false, warnings, err
		}
		e := &es[i]
		name := e.CAName
		if name == "" {
			name = e.Name
		}
		if e.DNSHostName == "" || name == "" {
			continue
		}
		reg, err := readWithTimeout(ctx, r, e.DNSHostName, name)
		if err != nil {
			if errors.Is(err, ErrUnsupported) {
				return false, warnings, err
			}
			if ctx.Err() != nil {
				return false, warnings, ctx.Err()
			}
			e.Registry = &model.CARegistry{Host: e.DNSHostName, Error: err.Error()}
			warnings = append(warnings, fmt.Sprintf("autorité %s (%s) : registre illisible : %v", name, e.DNSHostName, err))
			failed++
			continue
		}
		reg.Host = e.DNSHostName
		e.Registry = reg
		read++
	}
	if read == 0 && failed > 0 {
		return false, warnings, fmt.Errorf("aucun registre d'autorité lisible (%d échec(s))", failed)
	}
	return read > 0, warnings, nil
}

func readWithTimeout(ctx context.Context, r Reader, host, ca string) (*model.CARegistry, error) {
	type result struct {
		reg *model.CARegistry
		err error
	}
	ch := make(chan result, 1)
	go func() {
		reg, err := r.Read(host, ca)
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
