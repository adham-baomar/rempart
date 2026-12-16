// internal/collector/adcsweb/spnego.go
//
// Enveloppe SPNEGO (RFC 4178) d'un jeton Kerberos pour l'en-tête
// « Authorization: Negotiate » (RFC 4559) :
//
//	InitialContextToken ::= [APPLICATION 0] IMPLICIT SEQUENCE {
//	    thisMech   OID 1.3.6.1.5.5.2,
//	    innerToken NegotiationToken }
//	NegotiationToken ::= CHOICE { negTokenInit [0] NegTokenInit, … }
//	NegTokenInit ::= SEQUENCE {
//	    mechTypes [0] SEQUENCE OF OID,   -- Kerberos 1.2.840.113554.1.2.2
//	    mechToken [2] OCTET STRING }     -- jeton GSS-API Kerberos
package adcsweb

import (
	"encoding/asn1"
)

var (
	oidSPNEGO   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	oidKerberos = asn1.ObjectIdentifier{1, 2, 840, 113554, 1, 2, 2}
	oidMSKrb5   = asn1.ObjectIdentifier{1, 2, 840, 48018, 1, 2, 2}
)

// tlv encode un élément DER (classe et étiquette déjà dans tag).
func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	return append(out, content...)
}

func mustOID(o asn1.ObjectIdentifier) []byte {
	b, err := asn1.Marshal(o)
	if err != nil {
		panic(err) // OID constants : impossible
	}
	return b
}

// SPNEGOInit enveloppe un jeton Kerberos dans un NegTokenInit SPNEGO.
func SPNEGOInit(krbToken []byte) []byte {
	mechTypes := tlv(0x30, append(mustOID(oidKerberos), mustOID(oidMSKrb5)...))
	negInit := tlv(0x30, append(tlv(0xA0, mechTypes), tlv(0xA2, tlv(0x04, krbToken))...))
	inner := tlv(0xA0, negInit)
	return tlv(0x60, append(mustOID(oidSPNEGO), inner...))
}
