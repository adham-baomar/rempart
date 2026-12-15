// internal/winsec/agentrights.go
//
// Décodage des restrictions d'agents d'inscription d'une autorité de
// certification (valeur de registre EnrollmentAgentRights, sous
// HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA>).
//
// La valeur est un descripteur de sécurité auto-relatif. Chaque ACE de sa DACL
// est une ACE de rappel (ACCESS_ALLOWED_CALLBACK_ACE 0x09 ou
// ACCESS_DENIED_CALLBACK_ACE 0x0A) :
//   - son SID est l'agent d'inscription (compte ou groupe) ;
//   - ses données d'application décrivent les cibles et le modèle :
//     uint32 LE        nombre de SID cibles
//     SID binaires     cibles (comptes ou groupes au nom desquels l'agent
//     peut demander un certificat)
//     UTF-16LE + NUL   nom du modèle concerné ; absent ou vide = tous
//
// Format vérifié dans le code de Certipy (EnrollmentAgentRestriction,
// certipy/commands/ca.py) et de Certify (EnrollmentAgentRestriction.cs).
package winsec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// ErrInvalidAgentRights signale des données d'application illisibles.
var ErrInvalidAgentRights = errors.New("restriction d'agent d'inscription invalide")

// AgentRestriction est une entrée décodée d'EnrollmentAgentRights.
type AgentRestriction struct {
	// Allow est faux pour une ACE de refus.
	Allow bool `json:"allow"`
	// Agent est le compte ou le groupe d'agents d'inscription concerné.
	Agent SID `json:"agent"`
	// Targets sont les comptes ou groupes au nom desquels l'agent peut (ou ne
	// peut pas) demander un certificat.
	Targets []SID `json:"targets"`
	// Template est le nom du modèle concerné ; vide pour tous les modèles.
	Template string `json:"template,omitempty"`
}

// AllTemplates indique une restriction qui s'applique à tous les modèles.
func (r AgentRestriction) AllTemplates() bool { return r.Template == "" }

// ParseEnrollmentAgentRights décode la valeur EnrollmentAgentRights. Une valeur
// vide signifie l'absence de restriction (tout agent pour toute cible) : la
// fonction renvoie alors nil sans erreur. Une ACE d'un autre type que les ACE
// de rappel d'accès est ignorée.
func ParseEnrollmentAgentRights(b []byte) ([]AgentRestriction, error) {
	if len(b) == 0 {
		return nil, nil
	}
	sd, err := ParseSecurityDescriptor(b)
	if err != nil {
		return nil, err
	}
	if sd.DACL == nil {
		return nil, nil
	}
	out := make([]AgentRestriction, 0, len(sd.DACL.ACEs))
	for i, ace := range sd.DACL.ACEs {
		var allow bool
		switch ace.Type {
		case ACETypeAccessAllowedCallback:
			allow = true
		case ACETypeAccessDeniedCallback:
			allow = false
		default:
			continue
		}
		targets, template, err := parseAgentApplicationData(ace.ApplicationData)
		if err != nil {
			return nil, fmt.Errorf("ACE %d : %w", i, err)
		}
		out = append(out, AgentRestriction{Allow: allow, Agent: ace.SID, Targets: targets, Template: template})
	}
	return out, nil
}

// parseAgentApplicationData décode le nombre de cibles, les SID cibles puis le
// nom du modèle. Les octets nuls de remplissage en fin d'ACE sont ignorés.
func parseAgentApplicationData(b []byte) ([]SID, string, error) {
	if len(b) < 4 {
		// Pas de liste de cibles : comportement de Certipy (tous les modèles,
		// aucune cible explicite).
		return []SID{}, "", nil
	}
	count := binary.LittleEndian.Uint32(b)
	// Un SID occupe au moins 8 octets : borne le nombre annoncé avant d'allouer.
	if uint64(count)*8 > uint64(len(b)-4) {
		return nil, "", fmt.Errorf("%w : %d cibles annoncées pour %d octets", ErrInvalidAgentRights, count, len(b)-4)
	}
	targets := make([]SID, 0, count)
	off := 4
	for i := uint32(0); i < count; i++ {
		sid, n, err := ParseSID(b[off:])
		if err != nil {
			return nil, "", fmt.Errorf("%w : cible %d : %v", ErrInvalidAgentRights, i, err)
		}
		targets = append(targets, sid)
		off += n
	}
	rest := b[off:]
	if len(rest)%2 == 1 {
		rest = rest[:len(rest)-1]
	}
	u := make([]uint16, 0, len(rest)/2)
	for i := 0; i+1 < len(rest); i += 2 {
		c := binary.LittleEndian.Uint16(rest[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	template := strings.TrimSpace(string(utf16.Decode(u)))
	if template == "<All>" {
		template = ""
	}
	return targets, template, nil
}

// MarshalEnrollmentAgentRights encode des restrictions au format du registre
// (descripteur auto-relatif, DACL d'ACE de rappel). Elle sert aux tests et aux
// outils ; Rempart n'écrit jamais dans le registre.
func MarshalEnrollmentAgentRights(rs []AgentRestriction) ([]byte, error) {
	acl := &ACL{Revision: 2}
	for _, r := range rs {
		data := binary.LittleEndian.AppendUint32(nil, uint32(len(r.Targets)))
		for _, t := range r.Targets {
			data = append(data, t.Bytes()...)
		}
		for _, c := range utf16.Encode([]rune(r.Template)) {
			data = binary.LittleEndian.AppendUint16(data, c)
		}
		data = append(data, 0, 0)
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
		t := ACETypeAccessAllowedCallback
		if !r.Allow {
			t = ACETypeAccessDeniedCallback
		}
		acl.ACEs = append(acl.ACEs, ACE{Type: t, Mask: 0x00010000 | 0x1, SID: r.Agent, ApplicationData: data})
	}
	sd := &SecurityDescriptor{Revision: 1, DACL: acl}
	return sd.Marshal()
}
