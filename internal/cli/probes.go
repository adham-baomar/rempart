// internal/cli/probes.go
//
// Sondes actives de « rempart collect » (v3.2). Désactivées par défaut : aucune
// requête de sonde ne part sans demande explicite (--probe).

package cli

import (
	"slices"
	"strings"
)

// Familles de sondes de --probe.
const (
	probeWeb = "web" // inscription web AD CS (ESC8) : /certsrv/ et CES
	probePKI = "pki" // points HTTP de CDP, AIA et OCSP
	probeRPC = "rpc" // interfaces RPC de coercition des DC
)

var probeKinds = []string{probeWeb, probePKI, probeRPC}

type probeSet struct{ web, pki, rpc bool }

// selectProbes lit --probe (et l'ancienne option --rpc-coercion-probe) ;
// --no-web-enrollment et --no-pki-http retirent une famille.
func (f collectFlags) selectProbes() (probeSet, error) {
	var p probeSet
	for _, v := range f.probes {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case probeWeb:
			p.web = true
		case probePKI:
			p.pki = true
		case probeRPC:
			p.rpc = true
		case "all":
			p = probeSet{web: true, pki: true, rpc: true}
		default:
			return p, newUsageError("--probe %q : %s ou all attendu", v, strings.Join(probeKinds, ", "))
		}
	}
	p.rpc = p.rpc || f.rpcProbe
	if f.strictPassive && (p != probeSet{}) {
		return p, newUsageError("--strict-passive interdit toute sonde : retirer --probe et --rpc-coercion-probe")
	}
	p.web = p.web && !f.noWebEnroll
	p.pki = p.pki && !f.noPKIHTTP
	return p, nil
}

// missingProbes liste les familles non demandées.
func missingProbes(enabled []string) []string {
	var out []string
	for _, k := range probeKinds {
		if !slices.Contains(enabled, k) {
			out = append(out, k)
		}
	}
	return out
}
