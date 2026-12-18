// internal/collector/rpcprobe/pdu.go
//
// PDU DCE/RPC orientés connexion (C706 chapitre 12, MS-RPCE 2.2.2) : requête
// bind sans authentification et lecture de la réponse (bind_ack ou bind_nak).
// Aucun appel de méthode n'est émis : la liaison dit seulement si le serveur
// accepte un contexte de présentation pour l'interface.
package rpcprobe

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Types de PDU.
const (
	ptypeBind    = 11
	ptypeBindAck = 12
	ptypeBindNak = 13
	pfcFirstLast = 0x03
	maxFrag      = 4280
	headerLen    = 16
)

// ndrSyntax : syntaxe de transfert NDR 8a885d04-1ceb-11c9-9fe8-08002b104860 v2.
var ndrSyntax = mustUUID("8a885d04-1ceb-11c9-9fe8-08002b104860")

// uuidBytes encode un UUID texte au format DCE (trois premiers champs en
// petit-boutiste).
func uuidBytes(s string) ([16]byte, error) {
	var out [16]byte
	h := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != 16 {
		return out, fmt.Errorf("UUID invalide : %q", s)
	}
	binary.LittleEndian.PutUint32(out[0:], binary.BigEndian.Uint32(raw[0:]))
	binary.LittleEndian.PutUint16(out[4:], binary.BigEndian.Uint16(raw[4:]))
	binary.LittleEndian.PutUint16(out[6:], binary.BigEndian.Uint16(raw[6:]))
	copy(out[8:], raw[8:])
	return out, nil
}

func mustUUID(s string) [16]byte {
	b, err := uuidBytes(s)
	if err != nil {
		panic(err)
	}
	return b
}

// BuildBind construit une requête bind à un seul contexte de présentation :
// l'interface (uuid, version major.minor) avec la syntaxe NDR.
func BuildBind(callID uint32, uuid string, major, minor uint16) ([]byte, error) {
	iface, err := uuidBytes(uuid)
	if err != nil {
		return nil, err
	}
	const bodyLen = 4 + 4 + 4 + (4 + 20 + 20)
	b := make([]byte, headerLen+bodyLen)
	b[0], b[1], b[2], b[3] = 5, 0, ptypeBind, pfcFirstLast
	b[4] = 0x10 // représentation : petit-boutiste, ASCII, IEEE
	binary.LittleEndian.PutUint16(b[8:], uint16(len(b)))
	binary.LittleEndian.PutUint32(b[12:], callID)
	p := b[headerLen:]
	binary.LittleEndian.PutUint16(p[0:], maxFrag) // max_xmit_frag
	binary.LittleEndian.PutUint16(p[2:], maxFrag) // max_recv_frag
	// assoc_group_id = 0 (p[4:8])
	p[8] = 1 // n_context_elem
	c := p[12:]
	// p_cont_id = 0, n_transfer_syn = 1
	c[2] = 1
	copy(c[4:], iface[:])
	binary.LittleEndian.PutUint16(c[20:], major)
	binary.LittleEndian.PutUint16(c[22:], minor)
	copy(c[24:], ndrSyntax[:])
	binary.LittleEndian.PutUint32(c[40:], 2)
	return b, nil
}

// BindResult est l'issue d'une liaison.
type BindResult struct {
	// Accepted : contexte accepté (résultat 0 du bind_ack).
	Accepted bool
	// Detail : motif du refus, ou vide.
	Detail string
}

var errShort = errors.New("réponse RPC tronquée")

// rejectReason nomme un motif de refus de contexte (C706 12.6.3.1).
func rejectReason(r uint16) string {
	switch r {
	case 0:
		return "motif non précisé"
	case 1:
		return "syntaxe abstraite (interface) non prise en charge"
	case 2:
		return "syntaxe de transfert non prise en charge"
	case 3:
		return "limite locale dépassée"
	}
	return fmt.Sprintf("motif %d", r)
}

// nakReason nomme un motif de bind_nak (C706 12.6.4.10, MS-RPCE 2.2.2.5).
func nakReason(r uint16) string {
	switch r {
	case 0:
		return "motif non précisé"
	case 1:
		return "congestion temporaire"
	case 2:
		return "limite locale dépassée"
	case 4:
		return "version de protocole non prise en charge"
	case 8:
		return "type d'authentification non pris en charge"
	case 9:
		return "authentification invalide"
	}
	return fmt.Sprintf("motif %d", r)
}

// ParseBindResponse lit la réponse à BuildBind.
func ParseBindResponse(b []byte, callID uint32) (BindResult, error) {
	if len(b) < headerLen {
		return BindResult{}, errShort
	}
	if b[0] != 5 {
		return BindResult{}, fmt.Errorf("version RPC %d.%d inattendue", b[0], b[1])
	}
	if b[4]&0xF0 != 0x10 {
		return BindResult{}, errors.New("réponse RPC en gros-boutiste non prise en charge")
	}
	if frag := int(binary.LittleEndian.Uint16(b[8:])); frag < len(b) {
		b = b[:frag]
	}
	if id := binary.LittleEndian.Uint32(b[12:]); id != callID {
		return BindResult{}, fmt.Errorf("identifiant d'appel %d inattendu", id)
	}
	switch b[2] {
	case ptypeBindNak:
		if len(b) < headerLen+2 {
			return BindResult{}, errShort
		}
		return BindResult{Detail: "liaison refusée (bind_nak : " + nakReason(binary.LittleEndian.Uint16(b[headerLen:])) + ")"}, nil
	case ptypeBindAck:
	default:
		return BindResult{}, fmt.Errorf("type de PDU %d inattendu", b[2])
	}
	p := headerLen + 8 // max_xmit, max_recv, assoc_group_id
	if len(b) < p+2 {
		return BindResult{}, errShort
	}
	secLen := int(binary.LittleEndian.Uint16(b[p:]))
	p += 2 + secLen
	if r := p % 4; r != 0 { // alignement sur 4 octets depuis le début du PDU
		p += 4 - r
	}
	if len(b) < p+4+24 {
		return BindResult{}, errShort
	}
	if n := b[p]; n < 1 {
		return BindResult{}, errors.New("bind_ack sans résultat")
	}
	res := binary.LittleEndian.Uint16(b[p+4:])
	reason := binary.LittleEndian.Uint16(b[p+6:])
	switch res {
	case 0:
		return BindResult{Accepted: true}, nil
	case 1:
		return BindResult{Detail: "contexte refusé par l'utilisateur (" + rejectReason(reason) + ")"}, nil
	case 2:
		return BindResult{Detail: "contexte refusé par le fournisseur (" + rejectReason(reason) + ")"}, nil
	}
	return BindResult{Detail: fmt.Sprintf("résultat %d (%s)", res, rejectReason(reason))}, nil
}
