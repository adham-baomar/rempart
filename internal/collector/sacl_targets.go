// internal/collector/sacl_targets.go
//
// Objets dont la SACL est lue : une liste courte, déduite du snapshot.
package collector

import (
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// SACLTargets renvoie les objets sensibles du domaine : racine du domaine,
// AdminSDHolder, groupes privilégiés présents (Domain Admins, Schema Admins,
// Enterprise Admins, Administrators), krbtgt et objets des autorités
// d'entreprise.
func SACLTargets(snap *model.Snapshot) []model.SACLObject {
	var out []model.SACLObject
	dn := snap.Domain.DN
	if dn != "" {
		out = append(out,
			model.SACLObject{Role: model.SACLRoleDomainRoot, Name: snap.Domain.DNSName, DN: dn},
			model.SACLObject{Role: model.SACLRoleAdminSDHold, Name: "AdminSDHolder", DN: "CN=AdminSDHolder,CN=System," + dn})
	}
	dom := snap.Domain.SID
	for _, g := range snap.Groups {
		role := ""
		switch {
		case g.SID.Equal(winsec.MustParseSIDString("S-1-5-32-544")):
			role = model.SACLRoleAdmins
		case !dom.IsZero() && g.SID.Equal(dom.WithRID(512)):
			role = model.SACLRoleDomainAdmins
		case rootRID(g.SID, 518):
			role = model.SACLRoleSchemaAdmins
		case rootRID(g.SID, 519):
			role = model.SACLRoleEntAdmins
		}
		if role != "" && g.DN != "" {
			out = append(out, model.SACLObject{Role: role, Name: g.SAMAccountName, DN: g.DN})
		}
	}
	for _, u := range snap.Users {
		if !dom.IsZero() && u.SID.Equal(dom.WithRID(502)) && u.DN != "" {
			out = append(out, model.SACLObject{Role: model.SACLRoleKrbtgt, Name: u.SAMAccountName, DN: u.DN})
		}
	}
	if snap.ADCS != nil {
		for _, es := range snap.ADCS.EnrollmentServices {
			if es.DN != "" {
				name := es.CAName
				if name == "" {
					name = es.Name
				}
				out = append(out, model.SACLObject{Role: model.SACLRoleCA, Name: name, DN: es.DN})
			}
		}
	}
	return out
}

// rootRID : le SID est le RID donné d'un domaine (Schema et Enterprise Admins
// ne vivent que dans le domaine racine de la forêt).
func rootRID(sid winsec.SID, rid uint32) bool {
	if sid.RID() != rid {
		return false
	}
	_, ok := sid.Domain()
	return ok && !strings.HasPrefix(sid.String(), "S-1-5-32-")
}
