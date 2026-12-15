// internal/model/adtypes.go
//
// Types et conversions des valeurs brutes d'Active Directory :
//   - dates FILETIME (pwdLastSet, lastLogonTimestamp, accountExpires…) ;
//   - intervalles négatifs en 100 ns (maxPwdAge, lockoutDuration…) ;
//   - userAccountControl, groupType, msDS-SupportedEncryptionTypes.
//
// Références : [MS-ADTS] §2.2.16 (userAccountControl), §2.2.12 (groupType),
// [MS-KILE] §2.2.7 (msDS-SupportedEncryptionTypes).
package model

import (
	"math"
	"sort"
	"time"
)

// --------------------------------------------------------------------- dates

// fileTimeEpochOffset : secondes entre le 1er janvier 1601 et le 1er janvier 1970.
const fileTimeEpochOffset = 11644473600

// FileTimeToTime convertit un FILETIME AD (centaines de ns depuis 1601, UTC).
// 0 et 0x7FFFFFFFFFFFFFFF signifient « jamais » / « n'expire pas » : nil.
func FileTimeToTime(ft int64) *time.Time {
	if ft <= 0 || ft == math.MaxInt64 {
		return nil
	}
	sec := ft/10_000_000 - fileTimeEpochOffset
	nsec := (ft % 10_000_000) * 100
	t := time.Unix(sec, nsec).UTC()
	return &t
}

// TimeToFileTime est l'inverse de FileTimeToTime (utile aux tests et au diff).
func TimeToFileTime(t time.Time) int64 {
	return (t.Unix()+fileTimeEpochOffset)*10_000_000 + int64(t.Nanosecond()/100)
}

// IntervalToDuration convertit un intervalle AD (négatif, en centaines de ns) en
// durée positive. math.MinInt64 (« jamais ») et 0 renvoient 0.
func IntervalToDuration(v int64) time.Duration {
	if v == 0 || v == math.MinInt64 {
		return 0
	}
	if v < 0 {
		v = -v
	}
	if v > math.MaxInt64/100 {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(v * 100)
}

// ------------------------------------------------------- userAccountControl

// Bits de userAccountControl ([MS-ADTS] §2.2.16).
const (
	UACScript                     uint32 = 0x00000001
	UACAccountDisable             uint32 = 0x00000002
	UACHomedirRequired            uint32 = 0x00000008
	UACLockout                    uint32 = 0x00000010
	UACPasswdNotReqd              uint32 = 0x00000020
	UACPasswdCantChange           uint32 = 0x00000040
	UACEncryptedTextPwdAllowed    uint32 = 0x00000080
	UACTempDuplicateAccount       uint32 = 0x00000100
	UACNormalAccount              uint32 = 0x00000200
	UACInterdomainTrustAccount    uint32 = 0x00000800
	UACWorkstationTrustAccount    uint32 = 0x00001000
	UACServerTrustAccount         uint32 = 0x00002000
	UACDontExpirePassword         uint32 = 0x00010000
	UACMNSLogonAccount            uint32 = 0x00020000
	UACSmartcardRequired          uint32 = 0x00040000
	UACTrustedForDelegation       uint32 = 0x00080000
	UACNotDelegated               uint32 = 0x00100000
	UACUseDESKeyOnly              uint32 = 0x00200000
	UACDontReqPreauth             uint32 = 0x00400000
	UACPasswordExpired            uint32 = 0x00800000
	UACTrustedToAuthForDelegation uint32 = 0x01000000
	UACNoAuthDataRequired         uint32 = 0x02000000
	UACPartialSecretsAccount      uint32 = 0x04000000
	UACUseAESKeys                 uint32 = 0x08000000
)

var uacNames = map[uint32]string{
	UACScript:                     "SCRIPT",
	UACAccountDisable:             "ACCOUNTDISABLE",
	UACHomedirRequired:            "HOMEDIR_REQUIRED",
	UACLockout:                    "LOCKOUT",
	UACPasswdNotReqd:              "PASSWD_NOTREQD",
	UACPasswdCantChange:           "PASSWD_CANT_CHANGE",
	UACEncryptedTextPwdAllowed:    "ENCRYPTED_TEXT_PWD_ALLOWED",
	UACTempDuplicateAccount:       "TEMP_DUPLICATE_ACCOUNT",
	UACNormalAccount:              "NORMAL_ACCOUNT",
	UACInterdomainTrustAccount:    "INTERDOMAIN_TRUST_ACCOUNT",
	UACWorkstationTrustAccount:    "WORKSTATION_TRUST_ACCOUNT",
	UACServerTrustAccount:         "SERVER_TRUST_ACCOUNT",
	UACDontExpirePassword:         "DONT_EXPIRE_PASSWORD",
	UACMNSLogonAccount:            "MNS_LOGON_ACCOUNT",
	UACSmartcardRequired:          "SMARTCARD_REQUIRED",
	UACTrustedForDelegation:       "TRUSTED_FOR_DELEGATION",
	UACNotDelegated:               "NOT_DELEGATED",
	UACUseDESKeyOnly:              "USE_DES_KEY_ONLY",
	UACDontReqPreauth:             "DONT_REQ_PREAUTH",
	UACPasswordExpired:            "PASSWORD_EXPIRED",
	UACTrustedToAuthForDelegation: "TRUSTED_TO_AUTH_FOR_DELEGATION",
	UACNoAuthDataRequired:         "NO_AUTH_DATA_REQUIRED",
	UACPartialSecretsAccount:      "PARTIAL_SECRETS_ACCOUNT",
	UACUseAESKeys:                 "USE_AES_KEYS",
}

// UACFlagNames renvoie les noms des bits positionnés, triés par valeur.
// Les bits inconnus sont rendus sous la forme « 0x… ».
func UACFlagNames(uac uint32) []string {
	return flagNames(uac, uacNames)
}

// ------------------------------------------------------------------ groupType

// Bits de groupType ([MS-ADTS] §2.2.12).
const (
	GroupTypeBuiltinLocal uint32 = 0x00000001
	GroupTypeGlobal       uint32 = 0x00000002
	GroupTypeDomainLocal  uint32 = 0x00000004
	GroupTypeUniversal    uint32 = 0x00000008
	GroupTypeAppBasic     uint32 = 0x00000010
	GroupTypeAppQuery     uint32 = 0x00000020
	GroupTypeSecurity     uint32 = 0x80000000
)

// GroupScope renvoie « global », « domain_local », « universal » ou « builtin_local ».
func GroupScope(groupType uint32) string {
	switch {
	case groupType&GroupTypeUniversal != 0:
		return "universal"
	case groupType&GroupTypeGlobal != 0:
		return "global"
	case groupType&GroupTypeBuiltinLocal != 0:
		return "builtin_local"
	case groupType&GroupTypeDomainLocal != 0:
		return "domain_local"
	}
	return "unknown"
}

// ------------------------------------------------ msDS-SupportedEncryptionTypes

// Bits de msDS-SupportedEncryptionTypes ([MS-KILE] §2.2.7).
const (
	EncDESCBCCRC       uint32 = 0x01
	EncDESCBCMD5       uint32 = 0x02
	EncRC4HMAC         uint32 = 0x04
	EncAES128          uint32 = 0x08
	EncAES256          uint32 = 0x10
	EncAES256SK        uint32 = 0x20 // clés de session AES-SHA1 (AES256-CTS-HMAC-SHA1-96-SK)
	EncFASTSupported   uint32 = 0x10000
	EncCompoundIDSupp  uint32 = 0x20000
	EncClaimsSupported uint32 = 0x40000
	EncResourceSIDComp uint32 = 0x80000 // compression des SID de ressource désactivée
)

var encNames = map[uint32]string{
	EncDESCBCCRC:       "DES-CBC-CRC",
	EncDESCBCMD5:       "DES-CBC-MD5",
	EncRC4HMAC:         "RC4-HMAC",
	EncAES128:          "AES128-CTS-HMAC-SHA1-96",
	EncAES256:          "AES256-CTS-HMAC-SHA1-96",
	EncAES256SK:        "AES256-CTS-HMAC-SHA1-96-SK",
	EncFASTSupported:   "FAST-supported",
	EncCompoundIDSupp:  "Compound-identity-supported",
	EncClaimsSupported: "Claims-supported",
	EncResourceSIDComp: "Resource-SID-compression-disabled",
}

// EncryptionTypeNames décode msDS-SupportedEncryptionTypes.
func EncryptionTypeNames(v uint32) []string { return flagNames(v, encNames) }

// RC4Allowed indique si RC4 peut être utilisé pour les tickets de ce compte.
// Attribut absent ou nul : le KDC applique le comportement historique, qui
// autorise RC4 (sauf politique de domaine DefaultDomainSupportedEncTypes, non
// lisible en LDAP, à vérifier par une règle dédiée).
func RC4Allowed(v *uint32) bool {
	if v == nil || *v&(EncDESCBCCRC|EncDESCBCMD5|EncRC4HMAC|EncAES128|EncAES256) == 0 {
		return true
	}
	return *v&EncRC4HMAC != 0
}

// DESAllowed indique si un chiffrement DES est explicitement autorisé.
func DESAllowed(v *uint32) bool { return v != nil && *v&(EncDESCBCCRC|EncDESCBCMD5) != 0 }

// ----------------------------------------------------------------- commun

func flagNames(v uint32, names map[uint32]string) []string {
	var bits []uint32
	for b := uint32(1); b != 0; b <<= 1 {
		if v&b != 0 {
			bits = append(bits, b)
		}
	}
	sort.Slice(bits, func(i, j int) bool { return bits[i] < bits[j] })
	out := make([]string, 0, len(bits))
	for _, b := range bits {
		if n, ok := names[b]; ok {
			out = append(out, n)
		} else {
			out = append(out, "0x"+hex32(b))
		}
	}
	return out
}

func hex32(v uint32) string {
	const digits = "0123456789ABCDEF"
	var b [8]byte
	for i := 7; i >= 0; i-- {
		b[i] = digits[v&0xF]
		v >>= 4
	}
	return string(b[:])
}
