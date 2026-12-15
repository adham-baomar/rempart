// internal/winsec/sddl.go
//
// Rendu SDDL ([MS-DTYP] §2.5.1) des descripteurs et des ACE, pour les rapports
// et le débogage. Le rendu suit les conventions de
// ConvertSecurityDescriptorToStringSecurityDescriptor : alias de SID connus,
// abréviations de droits, masque en hexadécimal s'il contient un bit sans
// abréviation.
//
// Deux différences assumées :
//   - les alias relatifs au domaine (DA, EA…) ne sont produits que par SDDLDomain,
//     qui reçoit le SID du domaine ; String laisse ces SID sous forme numérique ;
//   - l'expression conditionnelle des ACE callback n'est pas décompilée : elle est
//     signalée par « ;<condition N octets> ». La chaîne n'est alors pas relisible
//     par Windows, ce qui n'est pas son but.
package winsec

import (
	"fmt"
	"strings"
)

// Alias de SID universels.
var sidAliases = map[string]string{
	"S-1-1-0":      "WD", // Everyone
	"S-1-3-0":      "CO", // CREATOR OWNER
	"S-1-3-1":      "CG", // CREATOR GROUP
	"S-1-3-4":      "OW", // OWNER RIGHTS
	"S-1-5-2":      "NU", // NETWORK
	"S-1-5-4":      "IU", // INTERACTIVE
	"S-1-5-6":      "SU", // SERVICE
	"S-1-5-7":      "AN", // ANONYMOUS LOGON
	"S-1-5-9":      "ED", // ENTERPRISE DOMAIN CONTROLLERS
	"S-1-5-10":     "PS", // SELF
	"S-1-5-11":     "AU", // Authenticated Users
	"S-1-5-12":     "RC", // RESTRICTED
	"S-1-5-18":     "SY", // SYSTEM
	"S-1-5-19":     "LS", // LOCAL SERVICE
	"S-1-5-20":     "NS", // NETWORK SERVICE
	"S-1-5-32-544": "BA", // Administrators
	"S-1-5-32-545": "BU", // Users
	"S-1-5-32-546": "BG", // Guests
	"S-1-5-32-547": "PU", // Power Users
	"S-1-5-32-548": "AO", // Account Operators
	"S-1-5-32-549": "SO", // Server Operators
	"S-1-5-32-550": "PO", // Print Operators
	"S-1-5-32-551": "BO", // Backup Operators
	"S-1-5-32-552": "RE", // Replicator
	"S-1-5-32-554": "RU", // Pre-Windows 2000 Compatible Access
	"S-1-5-32-555": "RD", // Remote Desktop Users
	"S-1-5-32-556": "NO", // Network Configuration Operators
	"S-1-16-4096":  "LW", // niveau d'intégrité bas
	"S-1-16-8192":  "ME", // moyen
	"S-1-16-12288": "HI", // élevé
	"S-1-16-16384": "SI", // système
}

// Alias relatifs au domaine (RID).
var domainRIDAliases = map[uint32]string{
	512: "DA", // Domain Admins
	513: "DU", // Domain Users
	514: "DG", // Domain Guests
	515: "DC", // Domain Computers
	516: "DD", // Domain Controllers
	517: "CA", // Cert Publishers
	518: "SA", // Schema Admins (domaine racine)
	519: "EA", // Enterprise Admins (domaine racine)
	520: "PA", // Group Policy Creator Owners
	521: "RO", // Read-only Domain Controllers
	522: "CN", // Cloneable Domain Controllers
	553: "RS", // RAS and IAS Servers
}

// Abréviations de droits. Les combinaisons exactes sont testées d'abord, comme
// le fait Windows, puis le masque est décomposé bit par bit.
var exactMaskAliases = []struct {
	mask AccessMask
	code string
}{
	{0x001F01FF, "FA"}, {0x00120089, "FR"}, {0x00120116, "FW"}, {0x001200A0, "FX"},
	{0x000F003F, "KA"}, {0x00020019, "KR"}, {0x00020006, "KW"},
}

var bitMaskAliases = []struct {
	bit  AccessMask
	code string
}{
	{RightGenericAll, "GA"}, {RightGenericRead, "GR"}, {RightGenericWrite, "GW"}, {RightGenericExecute, "GX"},
	{RightDSCreateChild, "CC"}, {RightDSDeleteChild, "DC"}, {RightDSList, "LC"}, {RightDSSelf, "SW"},
	{RightDSReadProperty, "RP"}, {RightDSWriteProperty, "WP"}, {RightDSDeleteTree, "DT"},
	{RightDSListObject, "LO"}, {RightDSControlAccess, "CR"},
	{RightDelete, "SD"}, {RightReadControl, "RC"}, {RightWriteDACL, "WD"}, {RightWriteOwner, "WO"},
}

var aceTypeCodes = map[ACEType]string{
	ACETypeAccessAllowed: "A", ACETypeAccessDenied: "D",
	ACETypeSystemAudit: "AU", ACETypeSystemAlarm: "AL",
	ACETypeAccessAllowedObject: "OA", ACETypeAccessDeniedObject: "OD",
	ACETypeSystemAuditObject: "OU", ACETypeSystemAlarmObject: "OL",
	ACETypeAccessAllowedCallback: "XA", ACETypeAccessDeniedCallback: "XD",
	ACETypeAccessAllowedCallbackObject: "ZA", ACETypeSystemAuditCallback: "XU",
	ACETypeSystemMandatoryLabel: "ML", ACETypeSystemResourceAttribute: "RA",
	ACETypeSystemScopedPolicyID: "SP",
}

var aceFlagCodes = []struct {
	flag ACEFlags
	code string
}{
	{ACEFlagObjectInherit, "OI"}, {ACEFlagContainerInherit, "CI"}, {ACEFlagNoPropagateInherit, "NP"},
	{ACEFlagInheritOnly, "IO"}, {ACEFlagInherited, "ID"},
	{ACEFlagSuccessfulAccess, "SA"}, {ACEFlagFailedAccess, "FA"},
}

// sddlWriter porte le SID de domaine éventuel.
type sddlWriter struct {
	domain *SID
	b      strings.Builder
}

func (w *sddlWriter) sid(s SID) {
	str := s.String()
	if a, ok := sidAliases[str]; ok {
		w.b.WriteString(a)
		return
	}
	if w.domain != nil && len(s.SubAuthorities) == len(w.domain.SubAuthorities)+1 {
		if d, ok := s.Domain(); ok && d.Equal(*w.domain) {
			if a, ok := domainRIDAliases[s.RID()]; ok {
				w.b.WriteString(a)
				return
			}
		}
	}
	w.b.WriteString(str)
}

// SDDLMask rend un masque comme dans une ACE SDDL.
func SDDLMask(m AccessMask) string {
	for _, e := range exactMaskAliases {
		if m == e.mask {
			return e.code
		}
	}
	var b strings.Builder
	rest := m
	for _, e := range bitMaskAliases {
		if m&e.bit != 0 {
			b.WriteString(e.code)
			rest &^= e.bit
		}
	}
	if rest != 0 || m == 0 {
		return fmt.Sprintf("%#x", uint32(m))
	}
	return b.String()
}

func (w *sddlWriter) ace(a ACE) {
	code, ok := aceTypeCodes[a.Type]
	if !ok {
		fmt.Fprintf(&w.b, "(%#x;%d octets non décodés)", uint8(a.Type), len(a.Raw))
		return
	}
	w.b.WriteByte('(')
	w.b.WriteString(code)
	w.b.WriteByte(';')
	for _, f := range aceFlagCodes {
		if a.Flags&f.flag != 0 {
			w.b.WriteString(f.code)
		}
	}
	w.b.WriteByte(';')
	w.b.WriteString(SDDLMask(a.Mask))
	w.b.WriteByte(';')
	if a.HasObjectType() {
		w.b.WriteString(a.ObjectType.String())
	}
	w.b.WriteByte(';')
	if a.HasInheritedObjectType() {
		w.b.WriteString(a.InheritedObjectType.String())
	}
	w.b.WriteByte(';')
	w.sid(a.SID)
	if len(a.ApplicationData) > 0 && (a.Type.IsCallback() || a.Type == ACETypeSystemResourceAttribute) {
		fmt.Fprintf(&w.b, ";<condition %d octets>", len(a.ApplicationData))
	}
	w.b.WriteByte(')')
}

func (w *sddlWriter) acl(prefix string, l *ACL, protected, autoReq, autoInh bool) {
	w.b.WriteString(prefix)
	if protected {
		w.b.WriteString("P")
	}
	if autoReq {
		w.b.WriteString("AR")
	}
	if autoInh {
		w.b.WriteString("AI")
	}
	for _, a := range l.ACEs {
		w.ace(a)
	}
}

func (w *sddlWriter) descriptor(sd *SecurityDescriptor) string {
	if sd.Owner != nil {
		w.b.WriteString("O:")
		w.sid(*sd.Owner)
	}
	if sd.Group != nil {
		w.b.WriteString("G:")
		w.sid(*sd.Group)
	}
	c := sd.Control
	switch {
	case sd.DACL != nil:
		w.acl("D:", sd.DACL, c&SEDACLProtected != 0, c&SEDACLAutoInheritReq != 0, c&SEDACLAutoInherited != 0)
	case sd.HasNullDACL():
		w.b.WriteString("D:NO_ACCESS_CONTROL")
	}
	if sd.SACL != nil {
		w.acl("S:", sd.SACL, c&SESACLProtected != 0, c&SESACLAutoInheritReq != 0, c&SESACLAutoInherited != 0)
	}
	return w.b.String()
}

// String rend le descripteur en SDDL avec les seuls alias universels.
func (sd *SecurityDescriptor) String() string {
	var w sddlWriter
	return w.descriptor(sd)
}

// SDDLDomain rend le descripteur en SDDL en remplaçant aussi les SID du domaine
// donné par leurs alias (DA, DU, EA…).
func (sd *SecurityDescriptor) SDDLDomain(domain SID) string {
	w := sddlWriter{domain: &domain}
	return w.descriptor(sd)
}

// String rend l'ACE seule en SDDL.
func (a ACE) String() string {
	var w sddlWriter
	w.ace(a)
	return w.b.String()
}
