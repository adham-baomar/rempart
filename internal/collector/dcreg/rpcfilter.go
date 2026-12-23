// internal/collector/dcreg/rpcfilter.go
//
// Décodage des filtres RPC persistants d'un DC (netsh rpc filter), lus dans
// HKLM\SYSTEM\CurrentControlSet\Services\BFE\Parameters\Policy\Persistent\Filter :
// une valeur REG_BINARY par filtre, nommée d'après la clé du filtre. Le format
// est la sérialisation NDR d'un FWPM_FILTER0 ; Microsoft ne la documente pas.
// Le décodage s'appuie sur ce qui a été observé sur des DC Windows Server 2016
// et 2022 et reste volontairement strict : toute valeur qui ne correspond pas
// à la forme attendue est ignorée (jamais interprétée comme une protection).
//
// Forme retenue (octets, little-endian) :
//
//	… GUID de la couche RPC_UM (16) · GUID de la sous-couche (16)
//	· poids FWP_VALUE0 (8) · nombre de conditions (4) · pointeur (4)
//	· type d'action (4) : 0x1001 blocage, 0x1002 autorisation …
//
// Les conditions portent chacune une clé de champ GUID. Le décodeur repère la
// clé if_uuid (RPC_IF_UUID) et la clé remote_user_token, puis les UUID
// d'interface surveillés dans le corps du filtre. Sans descripteur de
// sécurité lu : la condition sur le jeton n'est pas évaluée, seulement
// signalée.
package dcreg

import (
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/adham-baomar/rempart/internal/collector/rpcprobe"
	"github.com/adham-baomar/rempart/internal/model"
)

// CoercionInterfaces renvoie les UUID des interfaces de coercition testées
// par rpcprobe (sans doublon).
func CoercionInterfaces() []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range rpcprobe.Targets {
		if u := strings.ToLower(t.UUID); !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out
}

// Types d'action FWP_ACTION_TYPE.
const (
	fwpActionBlock  = 0x1001
	fwpActionPermit = 0x1002
)

var (
	// FWPM_LAYER_RPC_UM {75a89dda-95e4-40f3-adc7-7688a9c847e1}
	guidLayerRPCUM = guidBytes("75a89dda-95e4-40f3-adc7-7688a9c847e1")
	// FWPM_CONDITION_RPC_IF_UUID {7c9c7d9f-0075-4d35-a0d1-8311c4cf6af1}
	guidCondIfUUID = guidBytes("7c9c7d9f-0075-4d35-a0d1-8311c4cf6af1")
	// FWPM_CONDITION_REMOTE_USER_TOKEN {9bf0ee66-06c9-41b9-84da-288cb43af51f}
	guidCondUserToken = guidBytes("9bf0ee66-06c9-41b9-84da-288cb43af51f")
)

// guidBytes renvoie la forme binaire d'un GUID (champs 1 à 3 little-endian).
func guidBytes(s string) []byte {
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 {
		return nil
	}
	b := make([]byte, 16)
	for i := range b {
		var v byte
		for _, c := range h[2*i : 2*i+2] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v |= byte(c - '0')
			case c >= 'a' && c <= 'f':
				v |= byte(c-'a') + 10
			case c >= 'A' && c <= 'F':
				v |= byte(c-'A') + 10
			default:
				return nil
			}
		}
		b[i] = v
	}
	// Texte (big-endian) → binaire : inverser les trois premiers champs.
	b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
	b[4], b[5] = b[5], b[4]
	b[6], b[7] = b[7], b[6]
	return b
}

// ParseRPCFilter décode la valeur d'un filtre persistant. watched liste les
// UUID d'interface recherchés (forme texte) ; les interfaces trouvées dans le
// filtre sont renvoyées en minuscules. ok vaut faux si la valeur n'est pas un
// filtre RPC de la couche RPC_UM sous la forme attendue.
func ParseRPCFilter(key string, blob []byte, watched []string) (f model.RPCFilter, ok bool) {
	i := bytes.Index(blob, guidLayerRPCUM)
	if i < 0 || !bytes.Contains(blob, guidCondIfUUID) {
		return f, false
	}
	// Couche (16) + sous-couche (16) + poids (8), puis nombre de conditions,
	// pointeur et action.
	p := i + 16 + 16 + 8
	if p+12 > len(blob) {
		return f, false
	}
	n := binary.LittleEndian.Uint32(blob[p:])
	act := binary.LittleEndian.Uint32(blob[p+8:])
	if n == 0 || n > 64 {
		return f, false
	}
	switch act {
	case fwpActionBlock:
		f.Action = model.RPCFilterBlock
	case fwpActionPermit:
		f.Action = model.RPCFilterPermit
	default:
		return f, false
	}
	f.Key = strings.Trim(key, "{}")
	f.Conditions = int(n)
	f.UserToken = bytes.Contains(blob, guidCondUserToken)
	for _, w := range watched {
		if g := guidBytes(w); g != nil && bytes.Contains(blob, g) {
			f.Interfaces = append(f.Interfaces, strings.ToLower(w))
		}
	}
	return f, true
}
