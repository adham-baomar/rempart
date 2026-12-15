// internal/winsec/guid.go
//
// GUID Windows ([MS-DTYP] §2.3.4). Sur le fil (objectGUID, schemaIDGUID, ObjectType
// d'une ACE), les trois premiers champs sont little-endian et les huit derniers
// octets sont dans l'ordre : c'est l'encodage « mixed-endian » de Windows.
//
//	octets   68 c9 10 0e fb 78 d2 11 90 d4 00 c0 4f 79 dc 55
//	texte    0e10c968-78fb-11d2-90d4-00c04f79dc55   (extended right « Certificate-Enrollment »)
package winsec

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidGUID signale un GUID mal formé.
var ErrInvalidGUID = errors.New("GUID invalide")

// GUID est stocké dans l'ordre des octets du fil (encodage Windows).
type GUID [16]byte

// GUIDFromBytes lit un GUID binaire de 16 octets.
func GUIDFromBytes(b []byte) (GUID, error) {
	var g GUID
	if len(b) != 16 {
		return g, fmt.Errorf("%w : %d octets au lieu de 16", ErrInvalidGUID, len(b))
	}
	copy(g[:], b)
	return g, nil
}

// ParseGUID lit la forme textuelle « xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx »,
// avec ou sans accolades.
func ParseGUID(s string) (GUID, error) {
	var g GUID
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "{"), "}")
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return g, fmt.Errorf("%w : %q", ErrInvalidGUID, s)
	}
	raw, err := hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36])
	if err != nil {
		return g, fmt.Errorf("%w : %q", ErrInvalidGUID, s)
	}
	// Data1 (4 octets), Data2 (2), Data3 (2) : passage en little-endian.
	g[0], g[1], g[2], g[3] = raw[3], raw[2], raw[1], raw[0]
	g[4], g[5] = raw[5], raw[4]
	g[6], g[7] = raw[7], raw[6]
	copy(g[8:], raw[8:])
	return g, nil
}

// MustParseGUID est réservée aux constantes du code (panique si invalide).
func MustParseGUID(s string) GUID {
	g, err := ParseGUID(s)
	if err != nil {
		panic(err)
	}
	return g
}

// String renvoie la forme textuelle en minuscules, sans accolades.
func (g GUID) String() string {
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
		g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
}

// IsZero indique le GUID nul.
func (g GUID) IsZero() bool { return g == GUID{} }

// MarshalText écrit la forme textuelle (JSON, YAML).
func (g GUID) MarshalText() ([]byte, error) {
	if g.IsZero() {
		return []byte{}, nil
	}
	return []byte(g.String()), nil
}

// UnmarshalText lit la forme textuelle (chaîne vide = GUID nul).
func (g *GUID) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*g = GUID{}
		return nil
	}
	v, err := ParseGUID(string(b))
	if err != nil {
		return err
	}
	*g = v
	return nil
}
