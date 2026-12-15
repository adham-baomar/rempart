// internal/winsec/acl.go
//
// Listes de contrôle d'accès (ACL), [MS-DTYP] §2.4.5. En-tête de 8 octets :
//
//	octet 0     AclRevision (2 = ACL_REVISION, 4 = ACL_REVISION_DS si une ACE objet est présente)
//	octet 1     Sbz1
//	octets 2-3  AclSize, en-tête compris, little-endian
//	octets 4-5  AceCount, little-endian
//	octets 6-7  Sbz2
//
// puis AceCount ACE contiguës. AclSize peut dépasser la somme des ACE (espace
// libre en fin de liste) : cet espace est conservé dans Trailing pour un
// réencodage à l'identique.
package winsec

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrInvalidACL signale une ACL tronquée ou incohérente.
var ErrInvalidACL = errors.New("ACL invalide")

// Révisions d'ACL.
const (
	ACLRevision   uint8 = 2
	ACLRevisionDS uint8 = 4
)

const (
	aclHeaderSize = 8
	maxACLSize    = 0xFFFF
)

// ACL est une liste décodée.
type ACL struct {
	Revision uint8
	ACEs     []ACE
	// Trailing contient les octets entre la dernière ACE et AclSize.
	Trailing []byte
}

// ParseACL décode une ACL au début de b et renvoie aussi sa taille (AclSize).
func ParseACL(b []byte) (*ACL, int, error) {
	if len(b) < aclHeaderSize {
		return nil, 0, fmt.Errorf("%w : en-tête tronqué (%d octets)", ErrInvalidACL, len(b))
	}
	rev := b[0]
	if rev != ACLRevision && rev != ACLRevisionDS {
		return nil, 0, fmt.Errorf("%w : révision %d (2 ou 4 attendue)", ErrInvalidACL, rev)
	}
	size := int(binary.LittleEndian.Uint16(b[2:4]))
	count := int(binary.LittleEndian.Uint16(b[4:6]))
	if size < aclHeaderSize || size > len(b) {
		return nil, 0, fmt.Errorf("%w : AclSize %d hors limites (%d octets disponibles)", ErrInvalidACL, size, len(b))
	}
	// Chaque ACE fait au moins 4 octets : on refuse un AceCount impossible avant
	// d'allouer quoi que ce soit.
	if count > (size-aclHeaderSize)/aceHeaderSize {
		return nil, 0, fmt.Errorf("%w : %d ACE annoncées dans %d octets", ErrInvalidACL, count, size)
	}
	acl := &ACL{Revision: rev, ACEs: make([]ACE, 0, count)}
	off := aclHeaderSize
	for i := 0; i < count; i++ {
		ace, n, err := ParseACE(b[off:size])
		if err != nil {
			return nil, 0, fmt.Errorf("%w : ACE n°%d à l'offset %d : %v", ErrInvalidACL, i, off, err)
		}
		acl.ACEs = append(acl.ACEs, ace)
		off += n
	}
	if off < size {
		acl.Trailing = append([]byte(nil), b[off:size]...)
	}
	return acl, size, nil
}

// Size renvoie la taille encodée de l'ACL.
func (l *ACL) Size() int {
	n := aclHeaderSize + len(l.Trailing)
	for _, a := range l.ACEs {
		n += a.Size()
	}
	return n
}

// AppendBinary ajoute l'encodage de l'ACL à dst.
func (l *ACL) AppendBinary(dst []byte) ([]byte, error) {
	size := l.Size()
	if size > maxACLSize {
		return dst, fmt.Errorf("%w : taille %d supérieure à 65535", ErrInvalidACL, size)
	}
	if len(l.ACEs) > 0xFFFF {
		return dst, fmt.Errorf("%w : %d ACE", ErrInvalidACL, len(l.ACEs))
	}
	rev := l.Revision
	if rev == 0 {
		rev = ACLRevision
		for _, a := range l.ACEs {
			if a.Type.layout() == layoutObject {
				rev = ACLRevisionDS
				break
			}
		}
	}
	dst = append(dst, rev, 0)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(size))
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(l.ACEs)))
	dst = append(dst, 0, 0)
	var err error
	for i, a := range l.ACEs {
		if dst, err = a.AppendBinary(dst); err != nil {
			return dst, fmt.Errorf("ACE n°%d : %w", i, err)
		}
	}
	return append(dst, l.Trailing...), nil
}

// Evaluate rejoue l'algorithme de contrôle d'accès de [MS-DTYP] §2.5.3.2 sur
// cette ACL, pour un appelant dont les SID (utilisateur, groupes, SID
// implicites tels que Everyone ou Authenticated Users) sont reconnus par holds.
//
// Elle renvoie granted, vrai si tous les droits de want sont accordés, et
// denied, les bits de want refusés par une ACE de refus avant d'avoir été
// accordés. Comme Windows, l'algorithme parcourt les ACE dans l'ordre : une
// autorisation retire ses bits de la liste restante, un refus qui touche un bit
// restant fait échouer le contrôle.
//
// Limites connues, assumées hors ligne :
//   - les ACE conditionnelles (callback) sont ignorées, autorisation comme refus ;
//   - objectType est évalué comme un nœud isolé : pour qu'une ACE sur un jeu de
//     propriétés couvre ses attributs, utiliser EvaluateTypes avec les GUID
//     fournis par le schéma collecté (model.SchemaIndex.CoveringObjectTypes) ;
//   - les droits implicites du propriétaire sont gérés par SecurityDescriptor.Evaluate.
func (l *ACL) Evaluate(want AccessMask, objectType GUID, holds func(SID) bool) (granted bool, denied AccessMask) {
	return l.EvaluateTypes(want, []GUID{objectType}, holds)
}

// EvaluateTypes est Evaluate pour un nœud de l'arbre des types d'objet décrit
// par la liste de ses GUID : le nœud lui-même et ses ancêtres. Pour un attribut,
// on passe son schemaIDGUID et le rightsGuid de son jeu de propriétés : une ACE
// objet portant l'un ou l'autre s'applique, comme dans l'algorithme avec liste
// de types d'objet de [MS-DTYP] §2.5.3.2. Les GUID nuls sont ignorés.
func (l *ACL) EvaluateTypes(want AccessMask, objectTypes []GUID, holds func(SID) bool) (granted bool, denied AccessMask) {
	remaining := want.Normalize()
	if remaining == 0 {
		return true, 0
	}
	for _, a := range l.ACEs {
		if !a.AppliesToObject() || a.Type.IsCallback() {
			continue
		}
		if !a.Type.IsAllow() && !a.Type.IsDeny() {
			continue
		}
		if !a.matchesAnyObjectType(objectTypes) || !holds(a.SID) {
			continue
		}
		m := a.Mask.Normalize()
		if a.Type.IsDeny() {
			if hit := m & remaining; hit != 0 {
				return false, hit
			}
			continue
		}
		remaining &^= m
		if remaining == 0 {
			return true, 0
		}
	}
	return false, 0
}

// Equal compare deux ACL.
func (l *ACL) Equal(o *ACL) bool {
	if l == nil || o == nil {
		return l == o
	}
	if l.Revision != o.Revision || len(l.ACEs) != len(o.ACEs) || string(l.Trailing) != string(o.Trailing) {
		return false
	}
	for i := range l.ACEs {
		if !l.ACEs[i].Equal(o.ACEs[i]) {
			return false
		}
	}
	return true
}
