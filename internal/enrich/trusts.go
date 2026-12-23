// internal/enrich/trusts.go
//
// Enrichissement des relations d'approbation (collection trusts) : nature de
// l'approbation, sens, filtrage des SID, délégation de TGT, chiffrement et âge
// du dernier changement de l'objet (renouvelé avec le mot de passe
// d'approbation, normalement tous les 30 jours).
package enrich

import (
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Trust est une approbation enrichie.
type Trust struct {
	Partner           string `json:"partner" expr:"partner"`
	FlatName          string `json:"flatName" expr:"flatName"`
	SID               string `json:"sid" expr:"sid"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`

	// Direction : « entrante », « sortante » ou « bidirectionnelle », vue du
	// domaine audité. Outbound : le domaine audité approuve le partenaire, dont
	// les comptes peuvent accéder aux ressources auditées.
	Direction string `json:"direction" expr:"direction"`
	Inbound   bool   `json:"inbound" expr:"inbound"`
	Outbound  bool   `json:"outbound" expr:"outbound"`

	// Kind : « forêt », « externe », « intra-forêt », « MIT » ou « autre ».
	Kind         string `json:"kind" expr:"kind"`
	Forest       bool   `json:"forest" expr:"forest"`
	External     bool   `json:"external" expr:"external"`
	WithinForest bool   `json:"withinForest" expr:"withinForest"`
	MIT          bool   `json:"mit" expr:"mit"`
	Transitive   bool   `json:"transitive" expr:"transitive"`

	// SIDFiltering : le filtrage des SID protège le domaine audité des SID
	// injectés par le partenaire (sens sortant). Toujours faux à l'intérieur
	// d'une forêt, où il n'existe pas.
	SIDFiltering bool `json:"sidFiltering" expr:"sidFiltering"`
	// SIDHistoryEnabled : approbation de forêt avec historique des SID accepté
	// (TREAT_AS_EXTERNAL) ; les SID de RID ≥ 1000 du domaine audité passent.
	SIDHistoryEnabled bool `json:"sidHistoryEnabled" expr:"sidHistoryEnabled"`
	// TGTDelegation : délégation de TGT autorisée à travers l'approbation.
	TGTDelegation bool `json:"tgtDelegation" expr:"tgtDelegation"`
	// SelectiveAuthentication : authentification sélective activée.
	SelectiveAuthentication bool `json:"selectiveAuthentication" expr:"selectiveAuthentication"`
	// AES : AES déclaré dans msDS-SupportedEncryptionTypes. RC4Only : RC4 imposé
	// (USES_RC4_ENCRYPTION) ou types déclarés sans AES. Les deux sont faux si
	// l'attribut est absent (types par défaut du DC).
	AES     bool `json:"aes" expr:"aes"`
	RC4Only bool `json:"rc4Only" expr:"rc4Only"`

	// ChangedDays : jours depuis le dernier changement de l'objet (-1 si
	// inconnu). Le mot de passe d'approbation est renouvelé tous les 30 jours
	// et modifie l'objet : au-delà d'un an, il ne l'est plus.
	ChangedDays int    `json:"changedDays" expr:"changedDays"`
	Attributes  uint32 `json:"attributes" expr:"attributes"`
}

func enrichTrusts(trusts []model.Trust, now time.Time) []Trust {
	out := make([]Trust, 0, len(trusts))
	for _, t := range trusts {
		e := Trust{
			Partner: t.Partner, FlatName: t.FlatName, SID: t.SID, DistinguishedName: t.DN,
			Inbound: t.Inbound(), Outbound: t.Outbound(), Attributes: t.Attributes,
			Forest:                  t.Has(model.TrustForestTransitive),
			WithinForest:            t.Has(model.TrustWithinForest),
			MIT:                     t.Type == model.TrustTypeMIT,
			Transitive:              !t.Has(model.TrustNonTransitive),
			TGTDelegation:           t.Has(model.TrustCrossOrganizationEnableTGTDeleg),
			SelectiveAuthentication: t.Has(model.TrustCrossOrganization),
			ChangedDays:             -1,
		}
		e.External = !e.Forest && !e.WithinForest && (t.Type == model.TrustTypeUplevel || t.Type == model.TrustTypeDownlevel)
		switch {
		case e.Inbound && e.Outbound:
			e.Direction = "bidirectionnelle"
		case e.Outbound:
			e.Direction = "sortante"
		case e.Inbound:
			e.Direction = "entrante"
		default:
			e.Direction = "désactivée"
		}
		switch {
		case e.Forest:
			e.Kind = "forêt"
		case e.WithinForest:
			e.Kind = "intra-forêt"
		case e.MIT:
			e.Kind = "MIT"
		case e.External:
			e.Kind = "externe"
		default:
			e.Kind = "autre"
		}
		switch {
		case e.Forest:
			e.SIDHistoryEnabled = t.Has(model.TrustTreatAsExternal)
			e.SIDFiltering = !e.SIDHistoryEnabled
		case e.External:
			e.SIDFiltering = t.Has(model.TrustQuarantinedDomain)
		}
		aes := model.EncTypeAES128 | model.EncTypeAES256
		e.AES = t.EncryptionTypesSet && t.EncryptionTypes&aes != 0
		e.RC4Only = t.Has(model.TrustUsesRC4Encryption) || (t.EncryptionTypesSet && t.EncryptionTypes&aes == 0)
		if t.WhenChanged != nil {
			e.ChangedDays = int(now.Sub(*t.WhenChanged).Hours() / 24)
		}
		out = append(out, e)
	}
	return out
}
