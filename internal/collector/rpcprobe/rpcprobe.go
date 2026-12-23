// internal/collector/rpcprobe/rpcprobe.go
//
// Test facultatif (--rpc-coercion-probe) des interfaces RPC de coercition sur
// chaque contrôleur de domaine actif : MS-EFSR (PetitPotam) par \pipe\efsrpc
// et \pipe\lsarpc, MS-DFSNM (DFSCoerce) par \pipe\netdfs.
//
// Pour chaque couple canal / interface, Rempart ouvre le canal nommé SMB avec
// l'identité de la session courante, envoie une requête bind DCE/RPC sans
// authentification et lit la réponse. Aucune méthode n'est appelée et rien
// n'est écrit sur le DC. Une liaison acceptée signifie que l'interface est
// joignable : aucun filtre RPC ne la bloque. Ouvrir \pipe\efsrpc peut
// démarrer le service EFS s'il est en démarrage sur déclencheur.
package rpcprobe

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Timeout borne le test d'un canal (l'ouverture d'un canal distant n'est pas
// annulable).
const Timeout = 15 * time.Second

// ErrUnsupported : test impossible sur ce système.
var ErrUnsupported = errors.New("test des interfaces RPC non pris en charge sur ce système (Windows requis)")

// Erreurs de transport reconnues.
var (
	// ErrPipeAbsent : canal nommé inexistant.
	ErrPipeAbsent = errors.New("canal nommé inexistant")
	// ErrAccessDenied : ouverture refusée.
	ErrAccessDenied = errors.New("accès refusé")
)

// Transport échange un message avec un canal nommé d'un hôte.
type Transport interface {
	Exchange(host, pipe string, request []byte) ([]byte, error)
}

// Target est une interface à tester par un canal.
type Target struct {
	Protocol     string
	Pipe         string
	UUID         string
	Major, Minor uint16
}

// Targets : interfaces testées. UUID et canaux : MS-EFSR 1.9 (efsrpc
// df1941c5-fe89-4e79-bf10-463657acf44d, lsarpc
// c681d488-d850-11d0-8c52-00c04fd90f7e), MS-DFSNM 1.9 (netdfs
// 4fc742e0-4a10-11cf-8273-00aa004ae673 v3.0).
var Targets = []Target{
	{"MS-EFSR", "efsrpc", "df1941c5-fe89-4e79-bf10-463657acf44d", 1, 0},
	{"MS-EFSR", "lsarpc", "c681d488-d850-11d0-8c52-00c04fd90f7e", 1, 0},
	{"MS-DFSNM", "netdfs", "4fc742e0-4a10-11cf-8273-00aa004ae673", 3, 0},
}

// Collect teste chaque DC actif dont le nom DNS est connu. ok vaut faux si
// aucun DC n'a pu être testé (toutes les liaisons en erreur).
func Collect(ctx context.Context, t Transport, computers []model.Computer) (out []model.RPCProbe, ok bool, warnings []string, err error) {
	if t == nil {
		return nil, false, nil, ErrUnsupported
	}
	tested := 0
	for _, c := range computers {
		if !c.IsDomainController() || !c.Enabled {
			continue
		}
		host := strings.TrimSpace(c.DNSHostName)
		if host == "" {
			warnings = append(warnings, fmt.Sprintf("DC %s : nom DNS inconnu, interfaces RPC non testées", c.SAMAccountName))
			continue
		}
		p := model.RPCProbe{Host: host, Account: c.SAMAccountName}
		reached := false
		for i, tg := range Targets {
			if err := ctx.Err(); err != nil {
				return nil, false, warnings, err
			}
			r := probe(ctx, t, host, tg, uint32(i+1))
			if errors.Is(r.err, ErrUnsupported) {
				return nil, false, warnings, r.err
			}
			if r.res.Status != model.RPCProbeError {
				reached = true
			} else {
				warnings = append(warnings, fmt.Sprintf("DC %s : %s par \\pipe\\%s : %s", host, tg.Protocol, tg.Pipe, r.res.Detail))
			}
			p.Interfaces = append(p.Interfaces, r.res)
		}
		if reached {
			tested++
		}
		out = append(out, p)
	}
	return out, tested > 0, warnings, nil
}

type probeResult struct {
	res model.RPCInterfaceProbe
	err error
}

func probe(ctx context.Context, t Transport, host string, tg Target, callID uint32) probeResult {
	res := model.RPCInterfaceProbe{Protocol: tg.Protocol, Pipe: tg.Pipe, UUID: tg.UUID, Version: fmt.Sprintf("%d.%d", tg.Major, tg.Minor)}
	req, err := BuildBind(callID, tg.UUID, tg.Major, tg.Minor)
	if err != nil {
		res.Status, res.Detail = model.RPCProbeError, err.Error()
		return probeResult{res: res}
	}
	type reply struct {
		b   []byte
		err error
	}
	ch := make(chan reply, 1)
	go func() {
		b, err := t.Exchange(host, tg.Pipe, req)
		ch <- reply{b, err}
	}()
	timer := time.NewTimer(Timeout)
	defer timer.Stop()
	var rep reply
	select {
	case rep = <-ch:
	case <-timer.C:
		res.Status, res.Detail = model.RPCProbeError, fmt.Sprintf("délai de %s dépassé", Timeout)
		return probeResult{res: res}
	case <-ctx.Done():
		res.Status, res.Detail = model.RPCProbeError, ctx.Err().Error()
		return probeResult{res: res}
	}
	switch {
	case errors.Is(rep.err, ErrUnsupported):
		return probeResult{res: res, err: rep.err}
	case errors.Is(rep.err, ErrPipeAbsent):
		res.Status, res.Detail = model.RPCProbeAbsent, "canal \\pipe\\"+tg.Pipe+" inexistant"
		return probeResult{res: res}
	case errors.Is(rep.err, ErrAccessDenied):
		res.Status, res.Detail = model.RPCProbeDenied, "ouverture de \\pipe\\"+tg.Pipe+" refusée"
		return probeResult{res: res}
	case rep.err != nil:
		res.Status, res.Detail = model.RPCProbeError, rep.err.Error()
		return probeResult{res: res}
	}
	br, err := ParseBindResponse(rep.b, callID)
	switch {
	case err != nil:
		res.Status, res.Detail = model.RPCProbeError, err.Error()
	case br.Accepted:
		res.Status, res.Detail = model.RPCProbeExposed, "liaison acceptée sans authentification RPC"
	default:
		res.Status, res.Detail = model.RPCProbeRejected, br.Detail
	}
	return probeResult{res: res}
}
