// internal/model/rpcprobe.go
//
// Interfaces RPC de coercition testées sur les contrôleurs de domaine (v1.8,
// source rpc_coercion, collecte facultative --rpc-coercion-probe).
package model

// SourceRPCCoercion : liaison DCE/RPC (bind, sans appel de méthode) aux
// interfaces de coercition des DC par les canaux nommés SMB, avec l'identité
// de la session courante (Windows).
const SourceRPCCoercion = "rpc_coercion"

// Résultats d'une liaison.
const (
	// RPCProbeExposed : liaison acceptée, l'interface est joignable.
	RPCProbeExposed = "exposed"
	// RPCProbeRejected : liaison refusée (bind_nak ou contexte rejeté), par
	// exemple par un filtre RPC.
	RPCProbeRejected = "rejected"
	// RPCProbeAbsent : canal nommé inexistant (service arrêté ou absent).
	RPCProbeAbsent = "absent"
	// RPCProbeDenied : ouverture du canal refusée à l'identité courante.
	RPCProbeDenied = "denied"
	// RPCProbeError : autre échec (réseau, délai, réponse illisible).
	RPCProbeError = "error"
)

// RPCInterfaceProbe est le résultat de la liaison à une interface par un canal.
type RPCInterfaceProbe struct {
	// Protocol : MS-EFSR ou MS-DFSNM.
	Protocol string `json:"protocol"`
	// Pipe : canal nommé (efsrpc, lsarpc, netdfs).
	Pipe    string `json:"pipe"`
	UUID    string `json:"uuid"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

// RPCProbe regroupe les liaisons testées sur un contrôleur de domaine.
type RPCProbe struct {
	Host       string              `json:"host"`
	Account    string              `json:"account"`
	Interfaces []RPCInterfaceProbe `json:"interfaces"`
}
