// internal/collector/ldap/adcs.go
//
// Collecte AD CS : lecture de CN=Public Key Services,CN=Services dans la
// partition de configuration (voir internal/model/adcs.go pour son contenu).
//
// Tout se lit par LDAP avec un compte ordinaire. La configuration propre à
// chaque autorité (EditFlags, ESC6 ; droits sur l'autorité, ESC7 ; inscription
// web, ESC8) n'est pas dans l'annuaire : elle vient des sources rpc_registry
// (registre des autorités) et http_ca (collector/adcsweb).
//
// Une forêt sans AD CS n'a pas de conteneur Public Key Services : la collecte
// renvoie alors ADCS{Installed: false} sans erreur. Un sous-conteneur absent
// (pas de CN=AIA, par exemple) donne une liste vide.
package ldap

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	goldap "github.com/go-ldap/ldap/v3"

	"github.com/adham-baomar/rempart/internal/model"
)

const (
	publicKeyServicesRDN = "CN=Public Key Services,CN=Services,"

	filterCertTemplate      = "(objectClass=pKICertificateTemplate)"
	filterEnrollmentService = "(objectClass=pKIEnrollmentService)"
	filterCertAuthority     = "(objectClass=certificationAuthority)"
	filterEnterpriseOID     = "(objectClass=msPKI-Enterprise-Oid)"
	filterPKIContainer      = "(objectClass=container)"
	filterCRLDP             = "(objectClass=cRLDistributionPoint)"
)

// objectAttributes sont les attributs communs lus pour les objets AD CS
// (nTSecurityDescriptor est ajouté par WithSDFlags quand les ACL sont demandées).
var objectAttributes = []string{"objectGUID", "name", "objectClass", "whenCreated", "whenChanged"}

var templateAttributes = []string{
	"displayName", "msPKI-Cert-Template-OID", "msPKI-Template-Schema-Version", "revision",
	"msPKI-Template-Minor-Revision", "flags", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
	"msPKI-Private-Key-Flag", "msPKI-RA-Signature", "msPKI-RA-Application-Policies", "msPKI-RA-Policies",
	"pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "msPKI-Certificate-Policy",
	"msPKI-Minimal-Key-Size", "pKIExpirationPeriod", "pKIOverlapPeriod",
}

// CollectADCS lit la configuration AD CS de la forêt.
func (c *Conn) CollectADCS(ctx context.Context, rd *RootDSE, opts CollectOptions) (*model.ADCS, []string, error) {
	if rd.ConfigurationNamingContext == "" {
		return nil, nil, errors.New("RootDSE sans configurationNamingContext")
	}
	pks := publicKeyServicesRDN + rd.ConfigurationNamingContext
	out := &model.ADCS{}
	var warnings []string

	// Les conteneurs d'abord : leur absence signale une forêt sans AD CS.
	containers := collection[model.Object]{
		name: "conteneurs PKI", baseDN: pks, filter: filterPKIContainer,
		attrs:   objectAttributes,
		convert: func(r *attrReader) model.Object { return r.object() },
	}
	items, w, err := containers.run(ctx, c, opts)
	if isNoSuchObject(err) {
		c.log.Info("AD CS absent : pas de conteneur Public Key Services", "dn", pks)
		return out, nil, nil
	}
	if err != nil {
		return nil, w, err
	}
	out.Installed = true
	out.Containers = items
	warnings = append(warnings, w...)

	steps := []func() ([]string, error){
		func() (w []string, err error) {
			out.Templates, w, err = optional(collection[model.CertTemplate]{
				name: "modèles de certificats", baseDN: "CN=Certificate Templates," + pks,
				filter: filterCertTemplate, attrs: attributeList(objectAttributes, templateAttributes),
				convert: convertTemplate,
			}.run(ctx, c, opts))
			return w, err
		},
		func() (w []string, err error) {
			out.EnrollmentServices, w, err = optional(collection[model.EnrollmentService]{
				name: "autorités d'entreprise", baseDN: "CN=Enrollment Services," + pks,
				filter: filterEnrollmentService,
				attrs: attributeList(objectAttributes, []string{"cn", "displayName", "dNSHostName", "flags",
					"cACertificateDN", "certificateTemplates", "cACertificate", "msPKI-Enrollment-Servers"}),
				convert: func(r *attrReader) model.EnrollmentService {
					flags, _ := r.uint32v("flags")
					return model.EnrollmentService{
						Object: r.object(), CAName: r.str("cn"), DisplayName: r.str("displayName"),
						DNSHostName: r.str("dNSHostName"), Flags: flags, CACertSubjDN: r.str("cACertificateDN"),
						Templates: r.strs("certificateTemplates"), Certificates: r.certificates("cACertificate"),
						EnrollmentServers: r.strs("msPKI-Enrollment-Servers"),
					}
				},
			}.run(ctx, c, opts))
			return w, err
		},
		func() (w []string, err error) {
			out.RootCAs, w, err = optional(caCollection("autorités racines", "CN=Certification Authorities,"+pks).run(ctx, c, opts))
			return w, err
		},
		func() (w []string, err error) {
			out.AIACAs, w, err = optional(caCollection("autorités AIA", "CN=AIA,"+pks).run(ctx, c, opts))
			return w, err
		},
		func() ([]string, error) {
			cas, w, err := optional(caCollection("NTAuthCertificates", "CN=NTAuthCertificates,"+pks).run(ctx, c, opts))
			if len(cas) > 0 {
				out.NTAuth = &cas[0]
			}
			return w, err
		},
		func() (w []string, err error) {
			out.IssuancePolicies, w, err = optional(collection[model.IssuancePolicy]{
				name: "stratégies d'émission", baseDN: "CN=OID," + pks, filter: filterEnterpriseOID,
				attrs: attributeList(objectAttributes, []string{"displayName", "msPKI-Cert-Template-OID", "flags", "msDS-OIDToGroupLink"}),
				convert: func(r *attrReader) model.IssuancePolicy {
					flags, _ := r.uint32v("flags")
					return model.IssuancePolicy{
						Object: r.object(), DisplayName: r.str("displayName"), OID: r.str("msPKI-Cert-Template-OID"),
						Flags: flags, GroupLink: r.str("msDS-OIDToGroupLink"),
					}
				},
			}.run(ctx, c, opts))
			return w, err
		},
	}
	for _, step := range steps {
		w, err := step()
		warnings = append(warnings, w...)
		if err != nil {
			return nil, warnings, err
		}
	}
	// Les CRL en dernier : leur signature se vérifie avec les certificats
	// d'autorité lus ci-dessus. Un échec n'invalide pas le reste d'AD CS.
	crls, w, err := c.collectCRLs(ctx, pks, caCertificates(out), opts)
	warnings = append(warnings, w...)
	if err != nil {
		warnings = append(warnings, "CRL de l'annuaire (CN=CDP) non lues : "+err.Error())
	} else {
		out.CRLs, out.CDPRead = crls, true
	}
	return out, warnings, nil
}

// collectCRLs lit les CRL de base et delta publiées sous CN=CDP. Un
// conteneur absent (aucune publication LDAP) donne une liste vide.
func (c *Conn) collectCRLs(ctx context.Context, pks string, cas []model.Certificate, opts CollectOptions) ([]model.CRL, []string, error) {
	// Les descripteurs de sécurité des points de distribution sont inutiles.
	opts.SecurityDescriptors = false
	items, w, err := optional(collection[[]model.CRL]{
		name: "CRL de l'annuaire", baseDN: "CN=CDP," + pks, filter: filterCRLDP,
		attrs: []string{"cn", "certificateRevocationList", "deltaRevocationList"},
		convert: func(r *attrReader) []model.CRL {
			name, dn := r.str("cn"), r.e.DN
			host := crlHost(dn)
			var out []model.CRL
			for _, v := range []struct{ attr, kind string }{
				{"certificateRevocationList", model.CRLKindBase},
				{"deltaRevocationList", model.CRLKindDelta},
			} {
				for _, der := range r.e.GetEqualFoldRawAttributeValues(v.attr) {
					if len(der) < model.MinCRLSize {
						continue
					}
					crl := model.ParseCRL(der, v.kind, cas)
					crl.DN, crl.Name, crl.Host = dn, name, host
					if crl.ParseError != "" {
						r.fail(v.attr, errors.New(crl.ParseError))
					}
					out = append(out, crl)
				}
			}
			return out
		},
	}.run(ctx, c, opts))
	if err != nil {
		return nil, w, err
	}
	out := []model.CRL{}
	for _, l := range items {
		out = append(out, l...)
	}
	return out, w, nil
}

// crlHost renvoie le nom du serveur d'un point de distribution
// (CN=<autorité>,CN=<hôte>,CN=CDP,…).
func crlHost(dn string) string {
	parsed, err := goldap.ParseDN(dn)
	if err != nil || len(parsed.RDNs) < 2 || len(parsed.RDNs[1].Attributes) == 0 {
		return ""
	}
	return parsed.RDNs[1].Attributes[0].Value
}

// caCertificates rassemble les certificats d'autorité connus de l'annuaire.
func caCertificates(pki *model.ADCS) []model.Certificate {
	var out []model.Certificate
	for _, es := range pki.EnrollmentServices {
		out = append(out, es.Certificates...)
	}
	for _, list := range [][]model.CAObject{pki.RootCAs, pki.AIACAs} {
		for _, ca := range list {
			out = append(out, ca.Certificates...)
		}
	}
	if pki.NTAuth != nil {
		out = append(out, pki.NTAuth.Certificates...)
	}
	return out
}

func caCollection(name, base string) collection[model.CAObject] {
	return collection[model.CAObject]{
		name: name, baseDN: base, filter: filterCertAuthority,
		attrs: attributeList(objectAttributes, []string{"cACertificate"}),
		convert: func(r *attrReader) model.CAObject {
			return model.CAObject{Object: r.object(), Certificates: r.certificates("cACertificate")}
		},
	}
}

func convertTemplate(r *attrReader) model.CertTemplate {
	u := func(attr string) uint32 { v, _ := r.uint32v(attr); return v }
	return model.CertTemplate{
		Object:                r.object(),
		DisplayName:           r.str("displayName"),
		OID:                   r.str("msPKI-Cert-Template-OID"),
		SchemaVersion:         r.intv("msPKI-Template-Schema-Version"),
		Revision:              r.intv("revision"),
		MinorRevision:         r.intv("msPKI-Template-Minor-Revision"),
		Flags:                 u("flags"),
		CertificateNameFlag:   u("msPKI-Certificate-Name-Flag"),
		EnrollmentFlag:        u("msPKI-Enrollment-Flag"),
		PrivateKeyFlag:        u("msPKI-Private-Key-Flag"),
		RASignature:           r.intv("msPKI-RA-Signature"),
		RAApplicationPolicies: r.strs("msPKI-RA-Application-Policies"),
		RAIssuancePolicies:    r.strs("msPKI-RA-Policies"),
		ExtendedKeyUsage:      r.strs("pKIExtendedKeyUsage"),
		ApplicationPolicies:   r.strs("msPKI-Certificate-Application-Policy"),
		IssuancePolicies:      r.strs("msPKI-Certificate-Policy"),
		MinimalKeySize:        r.intv("msPKI-Minimal-Key-Size"),
		Validity:              r.pkiPeriod("pKIExpirationPeriod"),
		RenewalPeriod:         r.pkiPeriod("pKIOverlapPeriod"),
	}
}

// pkiPeriod lit pKIExpirationPeriod / pKIOverlapPeriod : 8 octets, entier signé
// little-endian, durée négative en unités de 100 ns ([MS-CRTD] §2.10).
func (r *attrReader) pkiPeriod(attr string) time.Duration {
	b := r.raw(attr)
	if b == nil {
		return 0
	}
	if len(b) != 8 {
		r.fail(attr, errors.New("période PKI : 8 octets attendus"))
		return 0
	}
	v := int64(binary.LittleEndian.Uint64(b))
	if v > 0 {
		v = -v // tolère une valeur positive, jamais émise par Windows
	}
	return model.IntervalToDuration(v)
}

// certificates décode les certificats DER d'un attribut multi-valué.
func (r *attrReader) certificates(attr string) []model.Certificate {
	vals := r.e.GetEqualFoldRawAttributeValues(attr)
	out := make([]model.Certificate, 0, len(vals))
	for _, der := range vals {
		cert := model.ParseCertificate(der)
		if cert.ParseError != "" {
			r.fail(attr, errors.New(cert.ParseError))
		}
		out = append(out, cert)
	}
	return out
}

// optional transforme « objet inexistant » en liste vide.
func optional[T any](items []T, w []string, err error) ([]T, []string, error) {
	if isNoSuchObject(err) {
		return nil, w, nil
	}
	return items, w, err
}

func isNoSuchObject(err error) bool {
	var le *goldap.Error
	return errors.As(err, &le) && le.ResultCode == goldap.LDAPResultNoSuchObject
}
