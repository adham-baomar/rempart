// internal/enrich/rights.go
//
// Droits effectifs sur un objet : pour chaque principal cité par une ACE
// d'autorisation de la DACL (et pour le propriétaire), on rejoue le contrôle
// d'accès Windows avec le jeton qu'aurait un membre de ce principal (voir
// Directory.Token). Les ACE de refus, l'ordre des ACE, les droits implicites du
// propriétaire sont donc pris en compte.
package enrich

import (
	"fmt"
	"sort"

	"github.com/adham-baomar/rempart/internal/winsec"
)

// TrusteeRights décrit ce qu'un principal peut faire sur un objet.
type TrusteeRights struct {
	Principal *Principal `json:"principal" expr:"principal"`

	FullControl        bool `json:"fullControl" expr:"fullControl"`               // GenericAll
	WriteDACL          bool `json:"writeDacl" expr:"writeDacl"`                   // modifier les permissions
	WriteOwner         bool `json:"writeOwner" expr:"writeOwner"`                 // prendre possession
	WriteAllProperties bool `json:"writeAllProperties" expr:"writeAllProperties"` // WriteProperty sans restriction
	AllExtendedRights  bool `json:"allExtendedRights" expr:"allExtendedRights"`   // ControlAccess sans restriction
	Enroll             bool `json:"enroll" expr:"enroll"`                         // Certificate-Enrollment
	AutoEnroll         bool `json:"autoEnroll" expr:"autoEnroll"`                 // Certificate-AutoEnrollment
	IsOwner            bool `json:"isOwner" expr:"isOwner"`
}

// CanModify indique un droit qui permet de réécrire l'objet ou ses permissions.
func (r TrusteeRights) CanModify() bool {
	return r.FullControl || r.WriteDACL || r.WriteOwner || r.WriteAllProperties
}

func (r TrusteeRights) any() bool {
	return r.CanModify() || r.AllExtendedRights || r.Enroll || r.AutoEnroll || r.IsOwner
}

// ObjectRights calcule les droits effectifs de chaque principal sur un objet.
// sd est le nTSecurityDescriptor brut ; nil donne une liste vide.
func (d *Directory) ObjectRights(sd []byte) ([]TrusteeRights, error) {
	if len(sd) == 0 {
		return nil, nil
	}
	desc, err := winsec.ParseSecurityDescriptor(sd)
	if err != nil {
		return nil, fmt.Errorf("descripteur illisible : %w", err)
	}
	if desc.HasUnprotectiveDACL() {
		// DACL NULL ou absente : tout le monde a tout.
		every := d.Lookup(sidEveryone)
		return []TrusteeRights{{Principal: every, FullControl: true, WriteDACL: true, WriteOwner: true,
			WriteAllProperties: true, AllExtendedRights: true, Enroll: true, AutoEnroll: true}}, nil
	}

	// Principaux candidats : SID des ACE d'autorisation applicables, et propriétaire.
	candidates := map[string]winsec.SID{}
	for _, a := range desc.DACL.ACEs {
		if !a.Type.IsAllow() || a.Type.IsCallback() || !a.AppliesToObject() || isPlaceholder(a.SID) {
			continue
		}
		candidates[a.SID.String()] = a.SID
	}
	if desc.Owner != nil && !isPlaceholder(*desc.Owner) {
		candidates[desc.Owner.String()] = *desc.Owner
	}

	keys := make([]string, 0, len(candidates))
	for k := range candidates {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var none winsec.GUID
	out := make([]TrusteeRights, 0, len(keys))
	for _, k := range keys {
		sid := candidates[k]
		tok := d.Token(sid)
		holds := func(s winsec.SID) bool { return tok[s.String()] }
		check := func(m winsec.AccessMask, types ...winsec.GUID) bool {
			if len(types) == 0 {
				types = []winsec.GUID{none}
			}
			ok, _ := desc.EvaluateTypes(m, types, holds)
			return ok
		}
		r := TrusteeRights{
			Principal:          d.Lookup(sid),
			FullControl:        check(winsec.DSGenericAll),
			WriteDACL:          check(winsec.RightWriteDACL),
			WriteOwner:         check(winsec.RightWriteOwner),
			WriteAllProperties: check(winsec.RightDSWriteProperty),
			AllExtendedRights:  check(winsec.RightDSControlAccess),
			Enroll:             check(winsec.RightDSControlAccess, winsec.RightCertificateEnrollment),
			AutoEnroll:         check(winsec.RightDSControlAccess, winsec.RightCertificateAutoEnrollment),
			IsOwner:            desc.Owner != nil && desc.Owner.Equal(sid),
		}
		if r.any() {
			out = append(out, r)
		}
	}
	return out, nil
}
