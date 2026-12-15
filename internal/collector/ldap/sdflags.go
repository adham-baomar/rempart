// internal/collector/ldap/sdflags.go
//
// Lecture de l'attribut nTSecurityDescriptor avec le contrôle LDAP_SERVER_SD_FLAGS_OID
// (1.2.840.113556.1.4.801, [MS-ADTS] §3.1.1.3.4.1.11).
//
// Sans ce contrôle, AD tente de renvoyer le descripteur complet, SACL comprise ;
// la SACL exige SeSecurityPrivilege, qu'un compte d'audit n'a pas (et ne doit pas
// avoir) : l'attribut est alors omis et les ACL deviennent invisibles. En ne
// demandant que OWNER | GROUP | DACL, un simple compte du domaine lit les ACL
// de la quasi-totalité des objets.
package ldap

import (
	"fmt"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// AttrSecurityDescriptor est le nom LDAP de l'attribut binaire du descripteur.
const AttrSecurityDescriptor = "nTSecurityDescriptor"

// Parties du descripteur de sécurité (SECURITY_INFORMATION).
const (
	SDOwner uint32 = 0x1 // OWNER_SECURITY_INFORMATION
	SDGroup uint32 = 0x2 // GROUP_SECURITY_INFORMATION
	SDDACL  uint32 = 0x4 // DACL_SECURITY_INFORMATION
	SDSACL  uint32 = 0x8 // SACL_SECURITY_INFORMATION (exige SeSecurityPrivilege)

	// SDFlagsAudit : ce que lit rempart par défaut.
	SDFlagsAudit = SDOwner | SDGroup | SDDACL
)

// SDFlagsControl construit le contrôle SD_FLAGS. Il est marqué critique : si un
// DC ne le reconnaissait pas, mieux vaut un refus explicite qu'une collecte
// silencieusement privée de toutes les ACL.
func SDFlagsControl(flags uint32) (goldap.Control, error) {
	if flags == 0 || flags&^(SDOwner|SDGroup|SDDACL|SDSACL) != 0 {
		return nil, fmt.Errorf("valeur SD_FLAGS invalide : %#x", flags)
	}
	return &goldap.ControlMicrosoftSDFlags{Criticality: true, ControlValue: int32(flags)}, nil
}

// WithSDFlags renvoie une copie de req qui demande nTSecurityDescriptor avec
// les parties indiquées. L'attribut est ajouté à la liste s'il n'y figure pas
// (une liste vide signifie « tous les attributs » et n'est pas modifiée).
func WithSDFlags(req *goldap.SearchRequest, flags uint32) (*goldap.SearchRequest, error) {
	ctrl, err := SDFlagsControl(flags)
	if err != nil {
		return nil, err
	}
	out := withControl(req, ctrl)
	if len(out.Attributes) > 0 && !containsFold(out.Attributes, AttrSecurityDescriptor) {
		out.Attributes = append(out.Attributes, AttrSecurityDescriptor)
	}
	return out, nil
}

// SecurityDescriptor renvoie la valeur binaire brute du descripteur d'une
// entrée (nil si absent : droits insuffisants ou contrôle non appliqué).
// Le décodage est fait par le package internal/winsec (Phase 3).
func SecurityDescriptor(e *goldap.Entry) []byte {
	if e == nil {
		return nil
	}
	v := e.GetEqualFoldRawAttributeValue(AttrSecurityDescriptor)
	if len(v) == 0 { // go-ldap renvoie une tranche vide quand l'attribut est absent
		return nil
	}
	return v
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}
