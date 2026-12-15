// internal/winsec/descriptor.go
//
// Descripteurs de sécurité au format auto-relatif ([MS-DTYP] §2.4.6), le seul
// renvoyé par LDAP pour nTSecurityDescriptor. En-tête de 20 octets :
//
//	octet 0       Revision (1)
//	octet 1       Sbz1 (octet de contrôle du gestionnaire de ressources, RM control)
//	octets 2-3    Control, little-endian (drapeaux SE_*)
//	octets 4-7    OffsetOwner
//	octets 8-11   OffsetGroup
//	octets 12-15  OffsetSacl
//	octets 16-19  OffsetDacl
//
// Chaque offset est compté depuis le début du descripteur ; 0 signifie absent.
// Les composants suivent l'en-tête dans un ordre libre : Parse mémorise l'ordre
// lu pour que Marshal reproduise le descripteur à l'octet près.
//
// Attention aux deux cas où la DACL ne protège rien : drapeau DACL_PRESENT avec
// un offset nul (DACL « NULL », accès total à tous) et absence du drapeau
// (aucune DACL, même effet). HasUnprotectiveDACL les signale.
package winsec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// ErrInvalidDescriptor signale un descripteur tronqué ou incohérent.
var ErrInvalidDescriptor = errors.New("descripteur de sécurité invalide")

// SDControl contient les drapeaux SE_* de l'en-tête.
type SDControl uint16

// Drapeaux de contrôle ([MS-DTYP] §2.4.6).
const (
	SEOwnerDefaulted     SDControl = 0x0001 // OD
	SEGroupDefaulted     SDControl = 0x0002 // GD
	SEDACLPresent        SDControl = 0x0004 // DP
	SEDACLDefaulted      SDControl = 0x0008 // DD
	SESACLPresent        SDControl = 0x0010 // SP
	SESACLDefaulted      SDControl = 0x0020 // SD
	SEDACLTrusted        SDControl = 0x0040 // DT
	SEServerSecurity     SDControl = 0x0080 // SS
	SEDACLAutoInheritReq SDControl = 0x0100 // DC
	SESACLAutoInheritReq SDControl = 0x0200 // SC
	SEDACLAutoInherited  SDControl = 0x0400 // DI
	SESACLAutoInherited  SDControl = 0x0800 // SI
	SEDACLProtected      SDControl = 0x1000 // PD : héritage bloqué sur la DACL
	SESACLProtected      SDControl = 0x2000 // PS
	SERMControlValid     SDControl = 0x4000 // RM : Sbz1 est significatif
	SESelfRelative       SDControl = 0x8000 // SR
	sdHeaderSize                   = 20
	sdRevision                     = 1
)

// Composants d'un descripteur, utilisés pour mémoriser leur ordre.
type sdPart uint8

const (
	partOwner sdPart = iota
	partGroup
	partSACL
	partDACL
)

// defaultLayout est l'ordre employé par RtlMakeSelfRelativeSD pour un
// descripteur construit en mémoire.
var defaultLayout = []sdPart{partSACL, partDACL, partOwner, partGroup}

// SecurityDescriptor est un descripteur décodé.
type SecurityDescriptor struct {
	Revision  uint8
	RMControl uint8 // Sbz1
	Control   SDControl

	Owner *SID // nil si absent (non demandé via SD_FLAGS, par exemple)
	Group *SID
	SACL  *ACL // nil si absente
	DACL  *ACL // nil si absente ou NULL : voir Control

	// layout est l'ordre des composants lus, pour Marshal.
	layout []sdPart
}

// ParseSecurityDescriptor décode un descripteur auto-relatif.
func ParseSecurityDescriptor(b []byte) (*SecurityDescriptor, error) {
	if len(b) < sdHeaderSize {
		return nil, fmt.Errorf("%w : %d octets, au moins %d attendus", ErrInvalidDescriptor, len(b), sdHeaderSize)
	}
	sd := &SecurityDescriptor{
		Revision:  b[0],
		RMControl: b[1],
		Control:   SDControl(binary.LittleEndian.Uint16(b[2:4])),
	}
	if sd.Revision != sdRevision {
		return nil, fmt.Errorf("%w : révision %d", ErrInvalidDescriptor, sd.Revision)
	}
	if sd.Control&SESelfRelative == 0 {
		return nil, fmt.Errorf("%w : format absolu (drapeau SE_SELF_RELATIVE absent)", ErrInvalidDescriptor)
	}
	offsets := [4]uint32{
		partOwner: binary.LittleEndian.Uint32(b[4:8]),
		partGroup: binary.LittleEndian.Uint32(b[8:12]),
		partSACL:  binary.LittleEndian.Uint32(b[12:16]),
		partDACL:  binary.LittleEndian.Uint32(b[16:20]),
	}
	// Un offset non nul sur un ACL dont le drapeau _PRESENT est absent est ignoré,
	// comme le fait Windows.
	if sd.Control&SESACLPresent == 0 {
		offsets[partSACL] = 0
	}
	if sd.Control&SEDACLPresent == 0 {
		offsets[partDACL] = 0
	}

	type located struct {
		part sdPart
		off  uint32
	}
	var present []located
	for p, off := range offsets {
		if off == 0 {
			continue
		}
		if off < sdHeaderSize || uint64(off) >= uint64(len(b)) {
			return nil, fmt.Errorf("%w : offset %d du composant %s hors limites (%d octets)",
				ErrInvalidDescriptor, off, sdPart(p), len(b))
		}
		present = append(present, located{sdPart(p), off})
	}
	sort.SliceStable(present, func(i, j int) bool { return present[i].off < present[j].off })

	for _, c := range present {
		data := b[c.off:]
		switch c.part {
		case partOwner, partGroup:
			sid, _, err := ParseSID(data)
			if err != nil {
				return nil, fmt.Errorf("%w : %s : %v", ErrInvalidDescriptor, c.part, err)
			}
			if c.part == partOwner {
				sd.Owner = &sid
			} else {
				sd.Group = &sid
			}
		case partSACL, partDACL:
			acl, _, err := ParseACL(data)
			if err != nil {
				return nil, fmt.Errorf("%w : %s : %v", ErrInvalidDescriptor, c.part, err)
			}
			if c.part == partSACL {
				sd.SACL = acl
			} else {
				sd.DACL = acl
			}
		}
		sd.layout = append(sd.layout, c.part)
	}
	return sd, nil
}

func (p sdPart) String() string {
	switch p {
	case partOwner:
		return "propriétaire"
	case partGroup:
		return "groupe principal"
	case partSACL:
		return "SACL"
	case partDACL:
		return "DACL"
	}
	return "composant inconnu"
}

// Marshal encode le descripteur au format auto-relatif. Les drapeaux
// SE_SELF_RELATIVE, SE_DACL_PRESENT et SE_SACL_PRESENT sont recalculés quand une
// ACL est fournie ; une DACL NULL (DACL nil avec SE_DACL_PRESENT) est conservée.
func (sd *SecurityDescriptor) Marshal() ([]byte, error) {
	ctrl := sd.Control | SESelfRelative
	if sd.DACL != nil {
		ctrl |= SEDACLPresent
	}
	if sd.SACL != nil {
		ctrl |= SESACLPresent
	}
	rev := sd.Revision
	if rev == 0 {
		rev = sdRevision
	}

	order := sd.layout
	if len(order) == 0 {
		order = defaultLayout
	}
	// Les composants présents mais absents de l'ordre mémorisé (ajoutés après
	// Parse) passent à la fin, dans l'ordre par défaut.
	seen := map[sdPart]bool{}
	full := make([]sdPart, 0, 4)
	for _, p := range append(append([]sdPart{}, order...), defaultLayout...) {
		if !seen[p] {
			seen[p] = true
			full = append(full, p)
		}
	}

	out := make([]byte, sdHeaderSize, 256)
	var offsets [4]uint32
	var err error
	for _, p := range full {
		start := uint32(len(out))
		switch p {
		case partOwner:
			if sd.Owner == nil {
				continue
			}
			out = append(out, sd.Owner.Bytes()...)
		case partGroup:
			if sd.Group == nil {
				continue
			}
			out = append(out, sd.Group.Bytes()...)
		case partSACL:
			if sd.SACL == nil {
				continue
			}
			if out, err = sd.SACL.AppendBinary(out); err != nil {
				return nil, fmt.Errorf("SACL : %w", err)
			}
		case partDACL:
			if sd.DACL == nil {
				continue
			}
			if out, err = sd.DACL.AppendBinary(out); err != nil {
				return nil, fmt.Errorf("DACL : %w", err)
			}
		}
		offsets[p] = start
	}
	out[0] = rev
	out[1] = sd.RMControl
	binary.LittleEndian.PutUint16(out[2:4], uint16(ctrl))
	binary.LittleEndian.PutUint32(out[4:8], offsets[partOwner])
	binary.LittleEndian.PutUint32(out[8:12], offsets[partGroup])
	binary.LittleEndian.PutUint32(out[12:16], offsets[partSACL])
	binary.LittleEndian.PutUint32(out[16:20], offsets[partDACL])
	return out, nil
}

// HasNullDACL indique une DACL NULL : drapeau présent, aucune liste. Tout le
// monde obtient alors un accès total à l'objet.
func (sd *SecurityDescriptor) HasNullDACL() bool {
	return sd.Control&SEDACLPresent != 0 && sd.DACL == nil
}

// HasUnprotectiveDACL indique un objet sans aucune restriction d'accès : DACL
// NULL ou DACL absente. Ne pas confondre avec un descripteur lu sans la DACL :
// avec SD_FLAGS, l'appelant sait ce qu'il a demandé.
func (sd *SecurityDescriptor) HasUnprotectiveDACL() bool { return sd.DACL == nil }

// IsDACLProtected indique que la DACL n'hérite pas de son parent.
func (sd *SecurityDescriptor) IsDACLProtected() bool { return sd.Control&SEDACLProtected != 0 }

// OwnerRightsSID est « OWNER RIGHTS » (S-1-3-4). Une ACE pour ce SID remplace les
// droits implicites du propriétaire.
var OwnerRightsSID = SID{Authority: 3, SubAuthorities: []uint32{4}}

// Evaluate indique si l'appelant obtient tous les droits de want sur l'objet,
// pour le GUID objectType (nul pour un droit sur l'objet entier).
//
// En plus de ACL.Evaluate, elle applique :
//   - l'accès total en cas de DACL NULL ou absente ;
//   - les droits implicites du propriétaire, ReadControl et WriteDacl, sauf si la
//     DACL contient une ACE pour OWNER RIGHTS ([MS-DTYP] §2.5.3.2) ;
//   - l'application des ACE OWNER RIGHTS au propriétaire.
func (sd *SecurityDescriptor) Evaluate(want AccessMask, objectType GUID, holds func(SID) bool) (granted bool, denied AccessMask) {
	return sd.EvaluateTypes(want, []GUID{objectType}, holds)
}

// EvaluateTypes est Evaluate avec une liste de types d'objet (voir ACL.EvaluateTypes).
func (sd *SecurityDescriptor) EvaluateTypes(want AccessMask, objectTypes []GUID, holds func(SID) bool) (granted bool, denied AccessMask) {
	if sd.HasUnprotectiveDACL() {
		return true, 0
	}
	isOwner := sd.Owner != nil && holds(*sd.Owner)
	ownerRightsACE := false
	for _, a := range sd.DACL.ACEs {
		if a.SID.Equal(OwnerRightsSID) {
			ownerRightsACE = true
			break
		}
	}
	w := want.Normalize()
	if isOwner && !ownerRightsACE {
		w &^= RightReadControl | RightWriteDACL
	}
	h := holds
	if isOwner {
		h = func(s SID) bool { return s.Equal(OwnerRightsSID) || holds(s) }
	}
	return sd.DACL.EvaluateTypes(w, objectTypes, h)
}

// Equal compare deux descripteurs (l'ordre interne des composants est ignoré).
func (sd *SecurityDescriptor) Equal(o *SecurityDescriptor) bool {
	if sd == nil || o == nil {
		return sd == o
	}
	return sd.Revision == o.Revision && sd.RMControl == o.RMControl && sd.Control == o.Control &&
		sidPtrEqual(sd.Owner, o.Owner) && sidPtrEqual(sd.Group, o.Group) &&
		sd.SACL.Equal(o.SACL) && sd.DACL.Equal(o.DACL)
}

func sidPtrEqual(a, b *SID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
