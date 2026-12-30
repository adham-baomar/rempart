// internal/drift/pki.go
//
// Dérive d'AD CS (modèles, autorités, certificats de confiance, registre des
// autorités) et des approbations.

package drift

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// compareSet signale les objets créés et supprimés, puis appelle both pour
// ceux des deux côtés.
func compareSet[T any](r *Report, category string, before, after map[string]T, name func(T) string, riskAdded, riskRemoved bool, both func(string, T, T)) {
	for _, k := range unionKeys(before, after) {
		old, was := before[k]
		now, is := after[k]
		switch {
		case is && !was:
			r.Changes = append(r.Changes, Change{Category: category, Kind: KindAdded, Object: name(now), Risk: riskAdded})
		case was && !is:
			r.Changes = append(r.Changes, Change{Category: category, Kind: KindRemoved, Object: name(old), Risk: riskRemoved})
		case both != nil:
			both(name(now), old, now)
		}
	}
}

func byKey[T any](v []T, key func(T) string) map[string]T {
	out := map[string]T{}
	for _, e := range v {
		out[key(e)] = e
	}
	return out
}

func thumbprints(c []model.Certificate) []string {
	var out []string
	for _, x := range c {
		out = append(out, x.SHA1+" "+x.Subject)
	}
	return out
}

func compareADCS(r *Report, a, b *state) {
	old, now := a.snap.ADCS, b.snap.ADCS
	if old == nil {
		old = &model.ADCS{}
	}
	if now == nil {
		now = &model.ADCS{}
	}
	templates := func(x *model.ADCS) map[string]model.CertTemplate {
		return byKey(x.Templates, func(t model.CertTemplate) string { return t.Key() })
	}
	compareSet(r, CategoryADCS, templates(old), templates(now), func(t model.CertTemplate) string { return "modèle " + t.Name }, true, false,
		func(object string, o, n model.CertTemplate) {
			m := func(field string, before, after any) {
				modified(r, CategoryADCS, object, field, fmt.Sprint(before), fmt.Sprint(after), true)
			}
			m("sujet (msPKI-Certificate-Name-Flag)", hexa(o.CertificateNameFlag), hexa(n.CertificateNameFlag))
			m("inscription (msPKI-Enrollment-Flag)", hexa(o.EnrollmentFlag), hexa(n.EnrollmentFlag))
			m("clé privée (msPKI-Private-Key-Flag)", hexa(o.PrivateKeyFlag), hexa(n.PrivateKeyFlag))
			m("drapeaux généraux", hexa(o.Flags), hexa(n.Flags))
			m("signatures d'agent exigées", o.RASignature, n.RASignature)
			m("stratégies d'application exigées des agents", joined(o.RAApplicationPolicies), joined(n.RAApplicationPolicies))
			m("stratégies d'émission exigées des agents", joined(o.RAIssuancePolicies), joined(n.RAIssuancePolicies))
			m("utilisations (EKU)", joined(o.ExtendedKeyUsage), joined(n.ExtendedKeyUsage))
			m("stratégies d'application", joined(o.ApplicationPolicies), joined(n.ApplicationPolicies))
			m("stratégies d'émission", joined(o.IssuancePolicies), joined(n.IssuancePolicies))
			m("taille de clé minimale", o.MinimalKeySize, n.MinimalKeySize)
			m("durée de validité", o.Validity, n.Validity)
			m("version du schéma", o.SchemaVersion, n.SchemaVersion)
		})

	cas := func(x *model.ADCS) map[string]model.EnrollmentService {
		return byKey(x.EnrollmentServices, func(e model.EnrollmentService) string { return e.Key() })
	}
	registry := a.snap.Meta.HasSource(model.SourceRPCRegistry) && b.snap.Meta.HasSource(model.SourceRPCRegistry)
	if !registry && len(old.EnrollmentServices)+len(now.EnrollmentServices) > 0 {
		r.NotComparable = append(r.NotComparable, Skipped{What: "registre des autorités de certification",
			Reason: "source " + model.SourceRPCRegistry + " absente d'un des deux snapshots"})
	}
	compareSet(r, CategoryADCS, cas(old), cas(now), func(e model.EnrollmentService) string { return "autorité " + e.CAName }, true, true,
		func(object string, o, n model.EnrollmentService) {
			listChanges(r, CategoryADCS, object, "modèle publié", o.Templates, n.Templates, true, false)
			listChanges(r, CategoryADCS, object, "service d'inscription (CES)", o.EnrollmentServers, n.EnrollmentServers, true, false)
			listChanges(r, CategoryADCS, object, "certificat", thumbprints(o.Certificates), thumbprints(n.Certificates), true, false)
			modified(r, CategoryADCS, object, "serveur", o.DNSHostName, n.DNSHostName, true)
			modified(r, CategoryADCS, object, "drapeaux", hexa(o.Flags), hexa(n.Flags), true)
			if registry {
				compareRegistry(r, b, object, o.Registry, n.Registry)
			}
		})

	certs := func(x *model.ADCS) map[string][]model.CAObject {
		out := map[string][]model.CAObject{"autorité racine": x.RootCAs, "autorité publiée (AIA)": x.AIACAs}
		if x.NTAuth != nil {
			out["NTAuthCertificates"] = []model.CAObject{*x.NTAuth}
		}
		return out
	}
	co, cn := certs(old), certs(now)
	for _, store := range unionKeys(co, cn) {
		all := func(l []model.CAObject) []string {
			var out []string
			for _, o := range l {
				out = append(out, thumbprints(o.Certificates)...)
			}
			return out
		}
		listChanges(r, CategoryADCS, store, "certificat", all(co[store]), all(cn[store]), true, false)
	}

	policies := func(x *model.ADCS) map[string]model.IssuancePolicy {
		return byKey(x.IssuancePolicies, func(p model.IssuancePolicy) string { return p.Key() })
	}
	compareSet(r, CategoryADCS, policies(old), policies(now), func(p model.IssuancePolicy) string { return "stratégie d'émission " + p.Name }, true, false,
		func(object string, o, n model.IssuancePolicy) {
			modified(r, CategoryADCS, object, "groupe lié (ESC13)", o.GroupLink, n.GroupLink, n.GroupLink != "")
			modified(r, CategoryADCS, object, "OID", o.OID, n.OID, true)
		})
}

func hexa(v uint32) string { return fmt.Sprintf("0x%X", v) }

func compareRegistry(r *Report, s *state, object string, o, n *model.CARegistry) {
	if o == nil || n == nil || o.Error != "" || n.Error != "" {
		r.NotComparable = append(r.NotComparable, Skipped{What: "registre de l'" + object, Reason: "registre non lu dans un des deux snapshots"})
		return
	}
	m := func(field, before, after string) { modified(r, CategoryADCS, object, field, before, after, true) }
	m("module de stratégie", o.ActivePolicy, n.ActivePolicy)
	m("EditFlags", hexa(o.EditFlags), hexa(n.EditFlags))
	m("RequestDisposition", hexa(o.RequestDisposition), hexa(n.RequestDisposition))
	m("InterfaceFlags", hexa(o.InterfaceFlags), hexa(n.InterfaceFlags))
	listChanges(r, CategoryADCS, object, "extension désactivée", o.DisableExtensionList, n.DisableExtensionList, true, false)
	if o.Extended && n.Extended {
		m("séparation des rôles", fmt.Sprint(o.RoleSeparationEnabled), fmt.Sprint(n.RoleSeparationEnabled))
		m("AuditFilter", fmt.Sprint(o.AuditFilter), fmt.Sprint(n.AuditFilter))
		listChanges(r, CategoryADCS, object, "publication des CRL", o.CRLPublicationURLs, n.CRLPublicationURLs, true, true)
		listChanges(r, CategoryADCS, object, "publication du certificat (AIA, OCSP)", o.CACertPublicationURLs, n.CACertPublicationURLs, true, true)
	} else {
		r.NotComparable = append(r.NotComparable, Skipped{What: "réglages étendus de l'" + object, Reason: "snapshot antérieur à la v1.8"})
	}
	if !bytes.Equal(o.EnrollmentAgentRights, n.EnrollmentAgentRights) {
		r.Changes = append(r.Changes, Change{Category: CategoryADCS, Kind: KindModified, Object: object,
			Field: "restrictions des agents d'inscription", Before: presence(o.EnrollmentAgentRights), After: "modifiées : " + presence(n.EnrollmentAgentRights), Risk: true})
	}
	compareSD(r, s, CategoryADCS, object+" (droits de l'autorité)", o.Security, n.Security, caRights())
}

func presence(b []byte) string {
	if len(b) == 0 {
		return "aucune restriction"
	}
	return "définies"
}

func compareTrusts(r *Report, a, b *state) {
	index := func(t []model.Trust) map[string]model.Trust {
		return byKey(t, func(t model.Trust) string { return strings.ToLower(t.Partner) })
	}
	compareSet(r, CategoryTrust, index(a.snap.Trusts), index(b.snap.Trusts), func(t model.Trust) string { return t.Partner }, true, false,
		func(object string, o, n model.Trust) {
			m := func(field, before, after string) { modified(r, CategoryTrust, object, field, before, after, true) }
			m("sens", direction(o.Direction), direction(n.Direction))
			m("type", fmt.Sprint(o.Type), fmt.Sprint(n.Type))
			m("attributs (trustAttributes)", hexa(o.Attributes), hexa(n.Attributes))
			m("chiffrement", hexa(o.EncryptionTypes), hexa(n.EncryptionTypes))
			m("SID du partenaire", o.SID, n.SID)
		})
}

func direction(d uint32) string {
	switch d {
	case model.TrustDirectionInbound:
		return "entrante"
	case model.TrustDirectionOutbound:
		return "sortante"
	case model.TrustDirectionInbound | model.TrustDirectionOutbound:
		return "bidirectionnelle"
	}
	return fmt.Sprint(d)
}
