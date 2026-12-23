// internal/enrich/sacl.go
//
// Audit des accès sur les objets sensibles (collection sacl_audit,
// v2.0-beta.4) : pour chaque objet dont la SACL a été lue (source ldap_sacl),
// on vérifie que la SACL audite les réussites des accès à haut risque par
// Everyone (ou Authenticated Users, Domain Users) :
//
//	racine du domaine  WriteDacl, WriteOwner, droit étendu
//	                   DS-Replication-Get-Changes-All (DCSync, événement 4662)
//	AdminSDHolder, groupes privilégiés, krbtgt, autorités de certification
//	                   WriteDacl, WriteOwner, écriture de propriétés
//
// Cet ensemble est le minimum que Rempart recommande pour retrouver, dans le
// journal Sécurité (événements 4662 et 5136, avec la sous-catégorie d'audit
// « Accès au service d'annuaire » et « Modification du service d'annuaire »),
// une prise de contrôle de ces objets. Une ACE héritée compte ; une ACE qui ne
// vise qu'un attribut précis (au lieu de toutes les propriétés) ou qui ne
// s'applique qu'aux enfants (InheritOnly) ne compte pas.
//
// Un objet dont la SACL est illisible n'est pas évalué (Readable faux).
package enrich

import (
	"fmt"
	"sort"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// SACLCheck est le résultat de l'analyse de la SACL d'un objet.
type SACLCheck struct {
	Name     string `json:"name" expr:"name"`
	Role     string `json:"role" expr:"role"`
	DN       string `json:"dn" expr:"dn"`
	Readable bool   `json:"readable" expr:"readable"`
	// Entries : nombre d'ACE d'audit de la SACL ; Missing : accès à haut
	// risque dont les réussites ne sont pas auditées par un principal large.
	Entries int      `json:"entries" expr:"entries"`
	Missing []string `json:"missing" expr:"missing"`
}

type saclRequirement struct {
	label string
	mask  winsec.AccessMask
	// objectType : droit étendu exigé (zéro : droit sur l'objet entier, ACE
	// sans type d'objet).
	objectType winsec.GUID
}

var (
	saclWriteDACL  = saclRequirement{label: "modification des permissions (WriteDacl)", mask: winsec.RightWriteDACL}
	saclWriteOwner = saclRequirement{label: "changement de propriétaire (WriteOwner)", mask: winsec.RightWriteOwner}
	saclWriteProps = saclRequirement{label: "écriture de propriétés (WriteProperty, toutes les propriétés)", mask: winsec.RightDSWriteProperty}
	saclDCSync     = saclRequirement{label: "réplication de l'annuaire (DS-Replication-Get-Changes-All, DCSync)",
		mask: winsec.RightDSControlAccess, objectType: winsec.RightDSReplicationGetChangesAll}
)

func saclRequirements(role string) []saclRequirement {
	if role == model.SACLRoleDomainRoot {
		return []saclRequirement{saclWriteDACL, saclWriteOwner, saclDCSync}
	}
	return []saclRequirement{saclWriteDACL, saclWriteOwner, saclWriteProps}
}

// auditACE : ACE d'audit (SystemAudit, avec ou sans type d'objet ou rappel).
func auditACE(t winsec.ACEType) bool {
	switch t {
	case winsec.ACETypeSystemAudit, winsec.ACETypeSystemAuditObject,
		winsec.ACETypeSystemAuditCallback, winsec.ACETypeSystemAuditCallbackObject:
		return true
	}
	return false
}

func enrichSACL(snap *model.Snapshot, d *Directory) []SACLCheck {
	out := []SACLCheck{}
	if snap.SACL == nil {
		return out
	}
	broad := map[string]bool{sidEveryone.String(): true, sidAuthenticated.String(): true}
	if !snap.Domain.SID.IsZero() {
		broad[snap.Domain.SID.WithRID(513).String()] = true
	}
	for _, o := range snap.SACL.Objects {
		c := SACLCheck{Name: o.Name, Role: o.Role, DN: o.DN, Missing: []string{}}
		if !o.Readable {
			out = append(out, c)
			continue
		}
		sd, err := winsec.ParseSecurityDescriptor(o.SecurityDescriptor)
		if err != nil {
			// Descripteur illisible : traité comme non lu (pas de faux défaut).
			out = append(out, c)
			continue
		}
		c.Readable = true
		var aces []winsec.ACE
		if sd.SACL != nil {
			for _, a := range sd.SACL.ACEs {
				if auditACE(a.Type) && a.Raw == nil {
					c.Entries++
					aces = append(aces, a)
				}
			}
		}
		for _, req := range saclRequirements(o.Role) {
			if !saclCovers(aces, broad, req) {
				c.Missing = append(c.Missing, req.label)
			}
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// saclCovers : une ACE d'audit des réussites, pour un principal large, qui
// s'applique à l'objet et couvre l'accès demandé.
func saclCovers(aces []winsec.ACE, broad map[string]bool, req saclRequirement) bool {
	for _, a := range aces {
		if a.Flags&winsec.ACEFlagSuccessfulAccess == 0 || a.IsInheritOnly() || !broad[a.SID.String()] || !a.Mask.Has(req.mask) {
			continue
		}
		switch {
		case req.objectType.IsZero():
			// Droit sur l'objet entier : une ACE limitée à un attribut ne suffit pas.
			if a.HasObjectType() {
				continue
			}
		default:
			// Droit étendu : tous les droits étendus (aucun type d'objet) ou celui-ci.
			if a.HasObjectType() && a.ObjectType != req.objectType {
				continue
			}
		}
		return true
	}
	return false
}

// saclUnavailable : pas de raison particulière (les règles exigent la source
// ldap_sacl) ; renvoie "" ou une explication si la source est là mais vide.
func saclUnavailable(snap *model.Snapshot) string {
	if snap.SACL == nil {
		return ""
	}
	for _, o := range snap.SACL.Objects {
		if o.Readable {
			return ""
		}
	}
	return fmt.Sprintf("aucune SACL lisible parmi %d objet(s) : le compte de collecte doit détenir SeSecurityPrivilege", len(snap.SACL.Objects))
}
