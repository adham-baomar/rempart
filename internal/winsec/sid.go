// internal/winsec/sid.go
//
// Identifiants de sécurité Windows (SID), format binaire [MS-DTYP] §2.4.2.2 :
//
//	octet 0     Revision (toujours 1)
//	octet 1     SubAuthorityCount (0 à 15)
//	octets 2-7  IdentifierAuthority, entier 48 bits big-endian
//	puis        SubAuthorityCount entiers 32 bits little-endian
//
// Forme textuelle [MS-DTYP] §2.4.2.1 : S-1-<autorité>-<sous-autorité>-…, l'autorité
// étant écrite en décimal si elle tient sur 32 bits, en hexadécimal (0x…) sinon.
//
// Ce package ne dépend que de la bibliothèque standard. Les descripteurs de
// sécurité et les ACE sont dans descriptor.go, acl.go et ace.go.
package winsec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	sidRevision          = 1
	maxSubAuthorities    = 15
	sidHeaderLen         = 8
	maxAuthorityValue    = 1<<48 - 1
	domainSubAuthorities = 4 // S-1-5-21-a-b-c : 21 + trois valeurs aléatoires
)

// ErrInvalidSID signale un SID mal formé.
var ErrInvalidSID = errors.New("SID invalide")

// SID est un identifiant de sécurité décodé. La valeur zéro n'est pas un SID valide.
type SID struct {
	Authority      uint64   // 48 bits
	SubAuthorities []uint32 // 0 à 15 éléments
}

// ParseSID décode un SID binaire. Elle renvoie aussi le nombre d'octets lus,
// utile pour les SID inclus dans une ACE ou un descripteur.
func ParseSID(b []byte) (SID, int, error) {
	if len(b) < sidHeaderLen {
		return SID{}, 0, fmt.Errorf("%w : %d octets, au moins %d attendus", ErrInvalidSID, len(b), sidHeaderLen)
	}
	if b[0] != sidRevision {
		return SID{}, 0, fmt.Errorf("%w : révision %d", ErrInvalidSID, b[0])
	}
	count := int(b[1])
	if count > maxSubAuthorities {
		return SID{}, 0, fmt.Errorf("%w : %d sous-autorités (15 au plus)", ErrInvalidSID, count)
	}
	size := sidHeaderLen + 4*count
	if len(b) < size {
		return SID{}, 0, fmt.Errorf("%w : tronqué (%d octets sur %d)", ErrInvalidSID, len(b), size)
	}
	var auth uint64
	for _, v := range b[2:8] {
		auth = auth<<8 | uint64(v)
	}
	subs := make([]uint32, count)
	for i := range subs {
		subs[i] = binary.LittleEndian.Uint32(b[sidHeaderLen+4*i:])
	}
	return SID{Authority: auth, SubAuthorities: subs}, size, nil
}

// SIDFromBytes décode un SID binaire qui doit occuper exactement b (attribut objectSid).
func SIDFromBytes(b []byte) (SID, error) {
	s, n, err := ParseSID(b)
	if err != nil {
		return SID{}, err
	}
	if n != len(b) {
		return SID{}, fmt.Errorf("%w : %d octets en trop", ErrInvalidSID, len(b)-n)
	}
	return s, nil
}

// ParseSIDString décode la forme textuelle « S-1-5-21-… ».
func ParseSIDString(s string) (SID, error) {
	parts := strings.Split(strings.TrimSpace(s), "-")
	if len(parts) < 3 || !strings.EqualFold(parts[0], "S") || parts[1] != "1" {
		return SID{}, fmt.Errorf("%w : %q", ErrInvalidSID, s)
	}
	var (
		auth uint64
		err  error
	)
	if a := parts[2]; strings.HasPrefix(a, "0x") || strings.HasPrefix(a, "0X") {
		auth, err = strconv.ParseUint(a[2:], 16, 48)
	} else {
		auth, err = strconv.ParseUint(a, 10, 48)
	}
	if err != nil {
		return SID{}, fmt.Errorf("%w : autorité %q", ErrInvalidSID, parts[2])
	}
	subs := parts[3:]
	if len(subs) > maxSubAuthorities {
		return SID{}, fmt.Errorf("%w : %d sous-autorités (15 au plus)", ErrInvalidSID, len(subs))
	}
	out := SID{Authority: auth, SubAuthorities: make([]uint32, len(subs))}
	for i, p := range subs {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return SID{}, fmt.Errorf("%w : sous-autorité %q", ErrInvalidSID, p)
		}
		out.SubAuthorities[i] = uint32(v)
	}
	return out, nil
}

// MustParseSIDString est réservée aux constantes du code (panique si invalide).
func MustParseSIDString(s string) SID {
	sid, err := ParseSIDString(s)
	if err != nil {
		panic(err)
	}
	return sid
}

// String renvoie la forme textuelle canonique.
func (s SID) String() string {
	var b strings.Builder
	b.Grow(16 + 11*len(s.SubAuthorities))
	b.WriteString("S-1-")
	if s.Authority >= 1<<32 {
		fmt.Fprintf(&b, "0x%012X", s.Authority)
	} else {
		b.WriteString(strconv.FormatUint(s.Authority, 10))
	}
	for _, v := range s.SubAuthorities {
		b.WriteByte('-')
		b.WriteString(strconv.FormatUint(uint64(v), 10))
	}
	return b.String()
}

// Bytes renvoie la forme binaire.
func (s SID) Bytes() []byte {
	out := make([]byte, sidHeaderLen+4*len(s.SubAuthorities))
	out[0] = sidRevision
	out[1] = byte(len(s.SubAuthorities))
	a := s.Authority & maxAuthorityValue
	for i := 7; i >= 2; i-- {
		out[i] = byte(a)
		a >>= 8
	}
	for i, v := range s.SubAuthorities {
		binary.LittleEndian.PutUint32(out[sidHeaderLen+4*i:], v)
	}
	return out
}

// IsZero indique un SID non initialisé.
func (s SID) IsZero() bool { return s.Authority == 0 && len(s.SubAuthorities) == 0 }

// Equal compare deux SID.
func (s SID) Equal(o SID) bool {
	if s.Authority != o.Authority || len(s.SubAuthorities) != len(o.SubAuthorities) {
		return false
	}
	for i := range s.SubAuthorities {
		if s.SubAuthorities[i] != o.SubAuthorities[i] {
			return false
		}
	}
	return true
}

// RID renvoie la dernière sous-autorité (identifiant relatif) ; 0 s'il n'y en a pas.
func (s SID) RID() uint32 {
	if len(s.SubAuthorities) == 0 {
		return 0
	}
	return s.SubAuthorities[len(s.SubAuthorities)-1]
}

// IsDomainSID indique un SID de domaine ou de compte de domaine (S-1-5-21-a-b-c[-rid]).
func (s SID) IsDomainSID() bool {
	return s.Authority == 5 && len(s.SubAuthorities) >= domainSubAuthorities && s.SubAuthorities[0] == 21
}

// Domain renvoie le SID du domaine d'un compte (S-1-5-21-a-b-c-rid → S-1-5-21-a-b-c).
func (s SID) Domain() (SID, bool) {
	if !s.IsDomainSID() || len(s.SubAuthorities) != domainSubAuthorities+1 {
		return SID{}, false
	}
	return SID{Authority: s.Authority, SubAuthorities: append([]uint32(nil), s.SubAuthorities[:domainSubAuthorities]...)}, true
}

// WithRID ajoute un RID à un SID de domaine (S-1-5-21-a-b-c + 512 → Domain Admins).
func (s SID) WithRID(rid uint32) SID {
	subs := make([]uint32, len(s.SubAuthorities), len(s.SubAuthorities)+1)
	copy(subs, s.SubAuthorities)
	return SID{Authority: s.Authority, SubAuthorities: append(subs, rid)}
}

// MarshalText permet d'écrire un SID en JSON sous forme textuelle.
func (s SID) MarshalText() ([]byte, error) {
	if s.IsZero() {
		return []byte{}, nil
	}
	return []byte(s.String()), nil
}

// UnmarshalText lit la forme textuelle (chaîne vide = SID zéro).
func (s *SID) UnmarshalText(b []byte) error {
	if len(b) == 0 {
		*s = SID{}
		return nil
	}
	v, err := ParseSIDString(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}
