// internal/winsec/accessmask.go
//
// Masques d'accès des objets Active Directory ([MS-ADTS] §5.1.3.2, [MS-DTYP] §2.4.3).
//
// Les 16 bits de poids faible sont propres aux objets d'annuaire (ADS_RIGHT_DS_*),
// les bits 16 à 20 sont les droits standards, et les 4 bits de poids fort sont les
// droits génériques. Le contrôleur de domaine ne stocke normalement pas de droit
// générique dans une ACE (il les convertit à l'écriture), mais un descripteur posé
// à la main ou par un outil tiers peut en contenir : Normalize les traduit avec la
// table de correspondance générique des objets d'annuaire avant toute comparaison.
package winsec

import (
	"fmt"
	"strings"
)

// AccessMask est un ACCESS_MASK 32 bits.
type AccessMask uint32

// Droits propres aux objets d'annuaire.
const (
	RightDSCreateChild   AccessMask = 0x00000001 // CC : créer des objets enfants
	RightDSDeleteChild   AccessMask = 0x00000002 // DC : supprimer des objets enfants
	RightDSList          AccessMask = 0x00000004 // LC : lister le contenu
	RightDSSelf          AccessMask = 0x00000008 // SW : écriture validée (Validated Write)
	RightDSReadProperty  AccessMask = 0x00000010 // RP : lire des attributs
	RightDSWriteProperty AccessMask = 0x00000020 // WP : écrire des attributs
	RightDSDeleteTree    AccessMask = 0x00000040 // DT : supprimer l'arborescence
	RightDSListObject    AccessMask = 0x00000080 // LO : lister l'objet
	RightDSControlAccess AccessMask = 0x00000100 // CR : droit étendu (Control Access)
)

// Droits standards.
const (
	RightDelete      AccessMask = 0x00010000 // SD
	RightReadControl AccessMask = 0x00020000 // RC : lire le descripteur
	RightWriteDACL   AccessMask = 0x00040000 // WD : modifier la DACL
	RightWriteOwner  AccessMask = 0x00080000 // WO : changer le propriétaire
	RightSynchronize AccessMask = 0x00100000

	RightAccessSystemSecurity AccessMask = 0x01000000 // lire ou écrire la SACL
	RightMaximumAllowed       AccessMask = 0x02000000
)

// Droits génériques.
const (
	RightGenericAll     AccessMask = 0x10000000 // GA
	RightGenericExecute AccessMask = 0x20000000 // GX
	RightGenericWrite   AccessMask = 0x40000000 // GW
	RightGenericRead    AccessMask = 0x80000000 // GR
)

// Correspondance générique des objets d'annuaire ([MS-ADTS] §5.1.3.3.2, table
// « DS_GENERIC_MAPPING »).
const (
	DSGenericRead    = RightReadControl | RightDSList | RightDSReadProperty | RightDSListObject
	DSGenericWrite   = RightReadControl | RightDSSelf | RightDSWriteProperty
	DSGenericExecute = RightReadControl | RightDSList
	// DSGenericAll vaut 0x000F01FF : tous les droits d'annuaire plus les droits
	// standards SD, RC, WD et WO. C'est le « Contrôle total » de l'interface.
	DSGenericAll = RightDSCreateChild | RightDSDeleteChild | RightDSList | RightDSSelf |
		RightDSReadProperty | RightDSWriteProperty | RightDSDeleteTree | RightDSListObject |
		RightDSControlAccess | RightDelete | RightReadControl | RightWriteDACL | RightWriteOwner
)

// Normalize remplace les droits génériques par les droits spécifiques qu'ils
// accordent sur un objet d'annuaire. Les autres bits sont conservés.
func (m AccessMask) Normalize() AccessMask {
	out := m &^ (RightGenericAll | RightGenericRead | RightGenericWrite | RightGenericExecute)
	if m&RightGenericAll != 0 {
		out |= DSGenericAll
	}
	if m&RightGenericRead != 0 {
		out |= DSGenericRead
	}
	if m&RightGenericWrite != 0 {
		out |= DSGenericWrite
	}
	if m&RightGenericExecute != 0 {
		out |= DSGenericExecute
	}
	return out
}

// Has indique si le masque, une fois normalisé, contient tous les bits de want
// (want est lui aussi normalisé).
func (m AccessMask) Has(want AccessMask) bool {
	w := want.Normalize()
	return m.Normalize()&w == w
}

// HasAny indique si le masque normalisé contient au moins un bit de want.
func (m AccessMask) HasAny(want AccessMask) bool {
	return m.Normalize()&want.Normalize() != 0
}

// maskNames donne les noms lisibles, dans l'ordre croissant des bits.
var maskNames = []struct {
	bit  AccessMask
	name string
}{
	{RightDSCreateChild, "CreateChild"},
	{RightDSDeleteChild, "DeleteChild"},
	{RightDSList, "ListChildren"},
	{RightDSSelf, "Self"},
	{RightDSReadProperty, "ReadProperty"},
	{RightDSWriteProperty, "WriteProperty"},
	{RightDSDeleteTree, "DeleteTree"},
	{RightDSListObject, "ListObject"},
	{RightDSControlAccess, "ControlAccess"},
	{RightDelete, "Delete"},
	{RightReadControl, "ReadControl"},
	{RightWriteDACL, "WriteDacl"},
	{RightWriteOwner, "WriteOwner"},
	{RightSynchronize, "Synchronize"},
	{RightAccessSystemSecurity, "AccessSystemSecurity"},
	{RightMaximumAllowed, "MaximumAllowed"},
	{RightGenericAll, "GenericAll"},
	{RightGenericExecute, "GenericExecute"},
	{RightGenericWrite, "GenericWrite"},
	{RightGenericRead, "GenericRead"},
}

// Names renvoie le nom de chaque bit présent. Un bit sans nom est rendu en
// hexadécimal. Le masque 0x000F01FF est rendu « FullControl » pour la lisibilité
// des rapports.
func (m AccessMask) Names() []string {
	if m == DSGenericAll {
		return []string{"FullControl"}
	}
	var out []string
	rest := m
	for _, n := range maskNames {
		if m&n.bit != 0 {
			out = append(out, n.name)
			rest &^= n.bit
		}
	}
	if rest != 0 {
		out = append(out, fmt.Sprintf("0x%08X", uint32(rest)))
	}
	return out
}

// String rend le masque sous la forme « 0x000F01FF (FullControl) ».
func (m AccessMask) String() string {
	if m == 0 {
		return "0x00000000"
	}
	return fmt.Sprintf("0x%08X (%s)", uint32(m), strings.Join(m.Names(), "|"))
}
