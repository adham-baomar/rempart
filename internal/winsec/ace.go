// internal/winsec/ace.go
//
// Entrées de contrôle d'accès (ACE), [MS-DTYP] §2.4.4.
//
// Toute ACE commence par un en-tête de 4 octets :
//
//	octet 0     AceType
//	octet 1     AceFlags
//	octets 2-3  AceSize, little-endian, en-tête compris
//
// Trois dispositions existent ensuite :
//
//	ACE simple   Mask (4) | SID
//	ACE objet    Mask (4) | Flags (4) | [ObjectType (16)] | [InheritedObjectType (16)] | SID
//	             (chaque GUID n'est présent que si son bit est levé dans Flags)
//	Les variantes « callback », « resource attribute » et les ACE objet callback
//	ajoutent des données d'application après le SID (expression conditionnelle…).
//
// Les octets qui suivent le SID jusqu'à AceSize sont conservés tels quels dans
// ApplicationData, ce qui couvre à la fois les données d'application et le
// remplissage éventuel : Marshal reproduit donc l'ACE à l'octet près. Un type
// inconnu est gardé en entier dans Raw, sans être interprété.
package winsec

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrInvalidACE signale une ACE tronquée ou incohérente.
var ErrInvalidACE = errors.New("ACE invalide")

// ACEType est le type d'une ACE.
type ACEType uint8

// Types d'ACE ([MS-DTYP] §2.4.4.1).
const (
	ACETypeAccessAllowed               ACEType = 0x00
	ACETypeAccessDenied                ACEType = 0x01
	ACETypeSystemAudit                 ACEType = 0x02
	ACETypeSystemAlarm                 ACEType = 0x03
	ACETypeAccessAllowedObject         ACEType = 0x05
	ACETypeAccessDeniedObject          ACEType = 0x06
	ACETypeSystemAuditObject           ACEType = 0x07
	ACETypeSystemAlarmObject           ACEType = 0x08
	ACETypeAccessAllowedCallback       ACEType = 0x09
	ACETypeAccessDeniedCallback        ACEType = 0x0A
	ACETypeAccessAllowedCallbackObject ACEType = 0x0B
	ACETypeAccessDeniedCallbackObject  ACEType = 0x0C
	ACETypeSystemAuditCallback         ACEType = 0x0D
	ACETypeSystemAlarmCallback         ACEType = 0x0E
	ACETypeSystemAuditCallbackObject   ACEType = 0x0F
	ACETypeSystemAlarmCallbackObject   ACEType = 0x10
	ACETypeSystemMandatoryLabel        ACEType = 0x11
	ACETypeSystemResourceAttribute     ACEType = 0x12
	ACETypeSystemScopedPolicyID        ACEType = 0x13
)

// aceLayout décrit la disposition binaire d'un type.
type aceLayout uint8

const (
	layoutUnknown aceLayout = iota
	layoutBasic             // Mask | SID [| données]
	layoutObject            // Mask | Flags | GUID? | GUID? | SID [| données]
)

func (t ACEType) layout() aceLayout {
	switch t {
	case ACETypeAccessAllowed, ACETypeAccessDenied, ACETypeSystemAudit, ACETypeSystemAlarm,
		ACETypeAccessAllowedCallback, ACETypeAccessDeniedCallback,
		ACETypeSystemAuditCallback, ACETypeSystemAlarmCallback,
		ACETypeSystemMandatoryLabel, ACETypeSystemResourceAttribute, ACETypeSystemScopedPolicyID:
		return layoutBasic
	case ACETypeAccessAllowedObject, ACETypeAccessDeniedObject,
		ACETypeSystemAuditObject, ACETypeSystemAlarmObject,
		ACETypeAccessAllowedCallbackObject, ACETypeAccessDeniedCallbackObject,
		ACETypeSystemAuditCallbackObject, ACETypeSystemAlarmCallbackObject:
		return layoutObject
	}
	return layoutUnknown
}

// IsAllow indique un type qui accorde des droits.
func (t ACEType) IsAllow() bool {
	return t == ACETypeAccessAllowed || t == ACETypeAccessAllowedObject ||
		t == ACETypeAccessAllowedCallback || t == ACETypeAccessAllowedCallbackObject
}

// IsDeny indique un type qui refuse des droits.
func (t ACEType) IsDeny() bool {
	return t == ACETypeAccessDenied || t == ACETypeAccessDeniedObject ||
		t == ACETypeAccessDeniedCallback || t == ACETypeAccessDeniedCallbackObject
}

// IsCallback indique un type conditionnel : ses droits ne s'appliquent que si
// l'expression contenue dans ApplicationData est vraie au moment du contrôle.
func (t ACEType) IsCallback() bool {
	switch t {
	case ACETypeAccessAllowedCallback, ACETypeAccessDeniedCallback,
		ACETypeAccessAllowedCallbackObject, ACETypeAccessDeniedCallbackObject,
		ACETypeSystemAuditCallback, ACETypeSystemAlarmCallback,
		ACETypeSystemAuditCallbackObject, ACETypeSystemAlarmCallbackObject:
		return true
	}
	return false
}

var aceTypeNames = map[ACEType]string{
	ACETypeAccessAllowed: "AccessAllowed", ACETypeAccessDenied: "AccessDenied",
	ACETypeSystemAudit: "SystemAudit", ACETypeSystemAlarm: "SystemAlarm",
	ACETypeAccessAllowedObject: "AccessAllowedObject", ACETypeAccessDeniedObject: "AccessDeniedObject",
	ACETypeSystemAuditObject: "SystemAuditObject", ACETypeSystemAlarmObject: "SystemAlarmObject",
	ACETypeAccessAllowedCallback: "AccessAllowedCallback", ACETypeAccessDeniedCallback: "AccessDeniedCallback",
	ACETypeAccessAllowedCallbackObject: "AccessAllowedCallbackObject",
	ACETypeAccessDeniedCallbackObject:  "AccessDeniedCallbackObject",
	ACETypeSystemAuditCallback:         "SystemAuditCallback", ACETypeSystemAlarmCallback: "SystemAlarmCallback",
	ACETypeSystemAuditCallbackObject: "SystemAuditCallbackObject",
	ACETypeSystemAlarmCallbackObject: "SystemAlarmCallbackObject",
	ACETypeSystemMandatoryLabel:      "SystemMandatoryLabel",
	ACETypeSystemResourceAttribute:   "SystemResourceAttribute",
	ACETypeSystemScopedPolicyID:      "SystemScopedPolicyId",
}

func (t ACEType) String() string {
	if n, ok := aceTypeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("ACEType(0x%02X)", uint8(t))
}

// ACEFlags sont les drapeaux d'héritage et d'audit de l'en-tête.
type ACEFlags uint8

// Drapeaux d'ACE ([MS-DTYP] §2.4.4.1).
const (
	ACEFlagObjectInherit      ACEFlags = 0x01 // OI : héritée par les objets feuilles
	ACEFlagContainerInherit   ACEFlags = 0x02 // CI : héritée par les conteneurs
	ACEFlagNoPropagateInherit ACEFlags = 0x04 // NP : héritée sur un seul niveau
	ACEFlagInheritOnly        ACEFlags = 0x08 // IO : ne s'applique pas à l'objet lui-même
	ACEFlagInherited          ACEFlags = 0x10 // ID : ACE héritée d'un parent
	ACEFlagSuccessfulAccess   ACEFlags = 0x40 // SA : audit des succès
	ACEFlagFailedAccess       ACEFlags = 0x80 // FA : audit des échecs
)

// Drapeaux d'une ACE objet (champ Flags, à ne pas confondre avec AceFlags).
const (
	ACEObjectTypePresent          uint32 = 0x1
	ACEInheritedObjectTypePresent uint32 = 0x2
)

const (
	aceHeaderSize    = 4
	minBasicACESize  = aceHeaderSize + 4 + 8 // en-tête, masque, SID sans sous-autorité
	minObjectACESize = aceHeaderSize + 8 + 8 // en-tête, masque, Flags, SID minimal
	maxACESize       = 0xFFFF                // AceSize est sur 16 bits
	objectTypeSize   = 16
)

// ACE est une entrée décodée.
type ACE struct {
	Type  ACEType
	Flags ACEFlags
	Mask  AccessMask

	// ObjectFlags, ObjectType et InheritedObjectType ne concernent que les ACE
	// objet. ObjectType est le GUID d'un attribut, d'un jeu de propriétés, d'un
	// droit étendu, d'une écriture validée ou d'une classe (selon le bit du masque).
	// InheritedObjectType restreint l'héritage à une classe d'objets.
	ObjectFlags         uint32
	ObjectType          GUID
	InheritedObjectType GUID

	SID SID

	// ApplicationData contient les octets situés après le SID jusqu'à AceSize.
	ApplicationData []byte

	// Raw contient l'ACE entière quand son type n'est pas reconnu. Les autres
	// champs sont alors vides, sauf Type et Flags.
	Raw []byte
}

// ParseACE décode une ACE au début de b et renvoie aussi sa taille (AceSize).
func ParseACE(b []byte) (ACE, int, error) {
	var a ACE
	if len(b) < aceHeaderSize {
		return a, 0, fmt.Errorf("%w : en-tête tronqué (%d octets)", ErrInvalidACE, len(b))
	}
	a.Type = ACEType(b[0])
	a.Flags = ACEFlags(b[1])
	size := int(binary.LittleEndian.Uint16(b[2:4]))
	if size < aceHeaderSize || size > len(b) {
		return a, 0, fmt.Errorf("%w : AceSize %d hors limites (%d octets disponibles)", ErrInvalidACE, size, len(b))
	}
	body := b[:size]

	switch a.Type.layout() {
	case layoutBasic:
		if size < minBasicACESize {
			return a, 0, fmt.Errorf("%w : %s de %d octets, minimum %d", ErrInvalidACE, a.Type, size, minBasicACESize)
		}
		a.Mask = AccessMask(binary.LittleEndian.Uint32(body[4:8]))
		if err := a.parseSIDAndData(body, 8); err != nil {
			return ACE{}, 0, err
		}
	case layoutObject:
		if size < minObjectACESize {
			return a, 0, fmt.Errorf("%w : %s de %d octets, minimum %d", ErrInvalidACE, a.Type, size, minObjectACESize)
		}
		a.Mask = AccessMask(binary.LittleEndian.Uint32(body[4:8]))
		a.ObjectFlags = binary.LittleEndian.Uint32(body[8:12])
		off := 12
		if a.ObjectFlags&ACEObjectTypePresent != 0 {
			if off+objectTypeSize > size {
				return ACE{}, 0, fmt.Errorf("%w : ObjectType tronqué", ErrInvalidACE)
			}
			copy(a.ObjectType[:], body[off:off+objectTypeSize])
			off += objectTypeSize
		}
		if a.ObjectFlags&ACEInheritedObjectTypePresent != 0 {
			if off+objectTypeSize > size {
				return ACE{}, 0, fmt.Errorf("%w : InheritedObjectType tronqué", ErrInvalidACE)
			}
			copy(a.InheritedObjectType[:], body[off:off+objectTypeSize])
			off += objectTypeSize
		}
		if err := a.parseSIDAndData(body, off); err != nil {
			return ACE{}, 0, err
		}
	default:
		a.Raw = append([]byte(nil), body...)
	}
	return a, size, nil
}

func (a *ACE) parseSIDAndData(body []byte, off int) error {
	sid, n, err := ParseSID(body[off:])
	if err != nil {
		return fmt.Errorf("%w : SID de l'ACE %s : %v", ErrInvalidACE, a.Type, err)
	}
	a.SID = sid
	if rest := body[off+n:]; len(rest) > 0 {
		a.ApplicationData = append([]byte(nil), rest...)
	}
	return nil
}

// Size renvoie la taille encodée de l'ACE.
func (a ACE) Size() int {
	switch a.Type.layout() {
	case layoutBasic:
		return aceHeaderSize + 4 + sidSize(a.SID) + len(a.ApplicationData)
	case layoutObject:
		n := aceHeaderSize + 8 + sidSize(a.SID) + len(a.ApplicationData)
		if a.ObjectFlags&ACEObjectTypePresent != 0 {
			n += objectTypeSize
		}
		if a.ObjectFlags&ACEInheritedObjectTypePresent != 0 {
			n += objectTypeSize
		}
		return n
	}
	return len(a.Raw)
}

func sidSize(s SID) int { return 8 + 4*len(s.SubAuthorities) }

// AppendBinary ajoute l'encodage de l'ACE à dst.
func (a ACE) AppendBinary(dst []byte) ([]byte, error) {
	layout := a.Type.layout()
	if layout == layoutUnknown {
		if len(a.Raw) < aceHeaderSize || len(a.Raw) > maxACESize {
			return dst, fmt.Errorf("%w : ACE brute de type %s sans contenu valide", ErrInvalidACE, a.Type)
		}
		return append(dst, a.Raw...), nil
	}
	if len(a.SID.SubAuthorities) > maxSubAuthorities {
		return dst, fmt.Errorf("%w : SID à %d sous-autorités", ErrInvalidACE, len(a.SID.SubAuthorities))
	}
	size := a.Size()
	if size > maxACESize {
		return dst, fmt.Errorf("%w : taille %d supérieure à 65535", ErrInvalidACE, size)
	}
	dst = append(dst, byte(a.Type), byte(a.Flags))
	dst = binary.LittleEndian.AppendUint16(dst, uint16(size))
	dst = binary.LittleEndian.AppendUint32(dst, uint32(a.Mask))
	if layout == layoutObject {
		dst = binary.LittleEndian.AppendUint32(dst, a.ObjectFlags)
		if a.ObjectFlags&ACEObjectTypePresent != 0 {
			dst = append(dst, a.ObjectType[:]...)
		}
		if a.ObjectFlags&ACEInheritedObjectTypePresent != 0 {
			dst = append(dst, a.InheritedObjectType[:]...)
		}
	}
	dst = append(dst, a.SID.Bytes()...)
	return append(dst, a.ApplicationData...), nil
}

// HasObjectType indique une ACE objet portant un ObjectType.
func (a ACE) HasObjectType() bool {
	return a.Type.layout() == layoutObject && a.ObjectFlags&ACEObjectTypePresent != 0
}

// HasInheritedObjectType indique une ACE objet restreinte à une classe héritière.
func (a ACE) HasInheritedObjectType() bool {
	return a.Type.layout() == layoutObject && a.ObjectFlags&ACEInheritedObjectTypePresent != 0
}

// IsInherited indique une ACE héritée d'un parent (drapeau ID).
func (a ACE) IsInherited() bool { return a.Flags&ACEFlagInherited != 0 }

// IsInheritOnly indique une ACE qui ne s'applique pas à l'objet qui la porte.
func (a ACE) IsInheritOnly() bool { return a.Flags&ACEFlagInheritOnly != 0 }

// AppliesToObject indique si l'ACE participe au contrôle d'accès sur l'objet qui
// la porte. L'algorithme de [MS-DTYP] §2.5.3.2 n'écarte que les ACE INHERIT_ONLY :
// InheritedObjectType n'intervient qu'au calcul de l'héritage, et le contrôleur
// de domaine pose déjà INHERIT_ONLY sur les ACE héritées dont la classe ne
// correspond pas à l'objet.
func (a ACE) AppliesToObject() bool { return !a.IsInheritOnly() }

// Grants indique si cette ACE, à elle seule, accorde tous les droits de want sur
// l'objet qui la porte, pour le GUID objectType (GUID nul : droit sur l'objet
// entier, par exemple WriteDacl).
//
// Règles appliquées :
//   - seules les ACE d'autorisation qui s'appliquent à l'objet comptent ;
//   - les ACE conditionnelles (callback) sont exclues : leur condition ne peut
//     pas être évaluée hors ligne ;
//   - une ACE sans ObjectType vaut pour tout objectType ;
//   - une ACE avec ObjectType ne vaut que pour ce GUID exact. La remontée d'un
//     attribut vers son jeu de propriétés demande le schéma : elle est faite par
//     le moteur d'analyse, pas ici.
//
// Les ACE de refus ne sont pas prises en compte : utiliser ACL.Evaluate pour un
// résultat qui respecte l'ordre des ACE.
func (a ACE) Grants(want AccessMask, objectType GUID) bool {
	if !a.Type.IsAllow() || a.Type.IsCallback() || !a.AppliesToObject() {
		return false
	}
	if !a.Mask.Has(want) {
		return false
	}
	return a.matchesObjectType(objectType)
}

func (a ACE) matchesObjectType(objectType GUID) bool {
	return a.matchesAnyObjectType([]GUID{objectType})
}

// matchesAnyObjectType : une ACE sans ObjectType vaut pour tout nœud ; sinon son
// ObjectType doit figurer, non nul, dans la liste.
func (a ACE) matchesAnyObjectType(objectTypes []GUID) bool {
	if !a.HasObjectType() {
		return true
	}
	for _, g := range objectTypes {
		if !g.IsZero() && a.ObjectType == g {
			return true
		}
	}
	return false
}

// Equal compare deux ACE champ par champ.
func (a ACE) Equal(o ACE) bool {
	return a.Type == o.Type && a.Flags == o.Flags && a.Mask == o.Mask &&
		a.ObjectFlags == o.ObjectFlags && a.ObjectType == o.ObjectType &&
		a.InheritedObjectType == o.InheritedObjectType && a.SID.Equal(o.SID) &&
		bytes.Equal(a.ApplicationData, o.ApplicationData) && bytes.Equal(a.Raw, o.Raw)
}
