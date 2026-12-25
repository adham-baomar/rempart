// internal/collector/sysvol/regpol.go
//
// Partie ordinateur des modèles d'administration d'une GPO
// (Machine/Registry.pol), au format PReg ([MS-GPREG] §2.3) :
//
//	en-tête   « PReg » (50 52 65 67) puis version 1, sur 4 octets petit-boutistes
//	entrée    [clé;nom;type;taille;données]
//
// Les crochets et points-virgules sont des caractères UTF-16LE ; la clé et le
// nom sont des chaînes UTF-16LE terminées par un zéro ; type et taille sont
// des entiers de 32 bits petit-boutistes ; les données font « taille »
// octets. Les noms spéciaux « **del.X », « **delvals. », « **DeleteValues »,
// « **DeleteKeys » et « **SecureKey » suppriment ou protègent des valeurs : ils
// ne définissent rien et sont ignorés. « **soft.X » écrit X seulement s'il
// n'existe pas : retenu comme X.
//
// Seules les clés suivies (trackedPolicyKeys) sont gardées, pour que le
// snapshot ne grossisse pas de tous les paramètres d'administration.
package sysvol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/adham-baomar/rempart/internal/model"
)

// trackedPolicyKeys : préfixes de clés (relatifs à HKLM, en minuscules)
// conservés depuis Registry.pol.
var trackedPolicyKeys = []string{
	`system\currentcontrolset\control\lsa`,
	`system\currentcontrolset\services\netlogon\parameters`,
	`system\currentcontrolset\services\ntds\parameters`,
	`system\currentcontrolset\services\lanmanserver\parameters`,
	`system\currentcontrolset\services\lanmanworkstation\parameters`,
	`system\currentcontrolset\control\securityproviders\wdigest`,
	`system\currentcontrolset\control\deviceguard`,
	`software\policies\microsoft\windows\deviceguard`,
	`software\policies\microsoft\windows\system`,
	// Blindage Kerberos (FAST) et revendications : KDC et client (v1.8).
	`software\microsoft\windows\currentversion\policies\system\kdc\parameters`,
	`software\microsoft\windows\currentversion\policies\system\kerberos\parameters`,
}

func trackedPolicyKey(key string) bool {
	l := strings.ToLower(strings.Trim(key, `\`))
	for _, p := range trackedPolicyKeys {
		if l == p || strings.HasPrefix(l, p+`\`) {
			return true
		}
	}
	return false
}

// Types de valeurs de registre retenus.
const (
	regSZ       = 1
	regExpandSZ = 2
	regDWORD    = 4
	regQWORD    = 11
)

var errPReg = errors.New("Registry.pol mal formé")

// parseRegistryPol lit un fichier Registry.pol et renvoie les valeurs des
// clés suivies, dans l'ordre du fichier. Un fichier tronqué renvoie les
// valeurs lues jusque-là et une erreur.
func parseRegistryPol(data []byte) ([]model.RegistryValue, error) {
	if len(data) < 8 || string(data[:4]) != "PReg" {
		return nil, fmt.Errorf("%w : signature PReg absente", errPReg)
	}
	if v := binary.LittleEndian.Uint32(data[4:8]); v != 1 {
		return nil, fmt.Errorf("%w : version %d inconnue", errPReg, v)
	}
	var out []model.RegistryValue
	p := 8
	char := func(want rune) bool {
		if p+2 > len(data) || rune(binary.LittleEndian.Uint16(data[p:])) != want {
			return false
		}
		p += 2
		return true
	}
	// str lit une chaîne UTF-16LE terminée par un zéro.
	str := func() (string, bool) {
		var u []uint16
		for p+2 <= len(data) {
			c := binary.LittleEndian.Uint16(data[p:])
			p += 2
			if c == 0 {
				return string(utf16.Decode(u)), true
			}
			u = append(u, c)
		}
		return "", false
	}
	u32 := func() (uint32, bool) {
		if p+4 > len(data) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(data[p:])
		p += 4
		return v, true
	}
	for p < len(data) {
		at := p
		bad := func(what string) ([]model.RegistryValue, error) {
			return out, fmt.Errorf("%w : %s (octet %d)", errPReg, what, at)
		}
		if !char('[') {
			return bad("« [ » attendu")
		}
		key, ok := str()
		if !ok || !char(';') {
			return bad("clé")
		}
		name, ok := str()
		if !ok || !char(';') {
			return bad("nom de valeur")
		}
		typ, ok := u32()
		if !ok || !char(';') {
			return bad("type")
		}
		size, ok := u32()
		if !ok || !char(';') {
			return bad("taille")
		}
		if uint64(p)+uint64(size) > uint64(len(data)) {
			return bad("données tronquées")
		}
		raw := data[p : p+int(size)]
		p += int(size)
		if !char(']') {
			return bad("« ] » attendu")
		}
		if strings.HasPrefix(name, "**soft.") {
			name = name[len("**soft."):]
		}
		if strings.HasPrefix(name, "**") || name == "" || !trackedPolicyKey(key) {
			continue
		}
		val, ok := regPolValue(typ, raw)
		if !ok {
			continue
		}
		t := int(typ)
		if t == regExpandSZ {
			t = regSZ
		}
		out = append(out, model.RegistryValue{Key: strings.Trim(key, `\`) + `\` + name, Type: t, Value: val, Source: model.RegistrySourcePol})
	}
	return out, nil
}

// regPolValue convertit des données en texte : DWORD et QWORD en décimal,
// chaînes sans le zéro final. Les autres types sont ignorés.
func regPolValue(typ uint32, raw []byte) (string, bool) {
	switch typ {
	case regDWORD:
		if len(raw) != 4 {
			return "", false
		}
		return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(raw)), 10), true
	case regQWORD:
		if len(raw) != 8 {
			return "", false
		}
		return strconv.FormatUint(binary.LittleEndian.Uint64(raw), 10), true
	case regSZ, regExpandSZ:
		if len(raw)%2 != 0 {
			return "", false
		}
		s := utf16String(raw, binary.LittleEndian)
		return strings.TrimRight(s, "\x00"), true
	}
	return "", false
}
