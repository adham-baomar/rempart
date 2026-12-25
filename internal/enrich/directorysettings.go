// internal/enrich/directorysettings.go
//
// Réglages de forêt lus dans la partition de configuration (v2.2) :
//
//   - dSHeuristics ([MS-ADTS] §6.1.1.2.4.1.2), positions comptées à partir
//     de 1 : 7e caractère « 2 » = opérations LDAP anonymes permises ; 16e
//     différent de « 0 » = groupes d'opérateurs exclus d'AdminSDHolder ; 28e
//     et 29e « 2 » = protections de KB5008383 (CVE-2021-42291) désactivées.
//   - clés racine KDS : tout principal qui lit ou contrôle une clé peut
//     calculer les mots de passe de tous les gMSA et dMSA de la forêt
//     (« Golden gMSA »). Par défaut : SYSTEM, Admins du domaine et de
//     l'entreprise.
//
// Et mappages de certificats faibles de altSecurityIdentities (ESC14,
// KB5014754).
package enrich

import (
	"fmt"
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// DirectorySettings décrit les réglages dSHeuristics de la forêt.
type DirectorySettings struct {
	Name         string `json:"name" expr:"name"`
	DSHeuristics string `json:"dsHeuristics" expr:"dsHeuristics"`
	// Issues : réglages affaiblis, en clair.
	Issues []string `json:"issues" expr:"issues"`
}

// KDSRootKey est une clé racine KDS et les principaux non attendus qui
// peuvent la lire ou la contrôler.
type KDSRootKey struct {
	Name              string   `json:"name" expr:"name"`
	DistinguishedName string   `json:"distinguishedName" expr:"distinguishedName"`
	ForeignPrincipals []string `json:"foreignPrincipals" expr:"foreignPrincipals"`
}

// dsHeuristicsIssues interprète les caractères sensibles de dSHeuristics.
func dsHeuristicsIssues(v string) []string {
	at := func(pos int) byte {
		if pos > len(v) {
			return 0
		}
		return v[pos-1]
	}
	issues := []string{}
	if at(7) == '2' {
		issues = append(issues, "opérations LDAP anonymes permises (7e caractère = 2)")
	}
	if c := at(16); c != 0 && c != '0' {
		issues = append(issues, fmt.Sprintf("groupes d'opérateurs exclus de la protection AdminSDHolder (16e caractère = %c)", c))
	}
	if at(28) == '2' {
		issues = append(issues, "contrôle des attributs à la création LDAP désactivé (28e caractère = 2, KB5008383)")
	}
	if at(29) == '2' {
		issues = append(issues, "restriction des droits implicites du propriétaire désactivée (29e caractère = 2, KB5008383)")
	}
	return issues
}

func enrichDirectorySettings(snap *model.Snapshot) []DirectorySettings {
	out := []DirectorySettings{}
	if snap.Forest == nil || snap.Forest.DSHeuristics == nil {
		return out
	}
	v := *snap.Forest.DSHeuristics
	return append(out, DirectorySettings{Name: snap.Forest.RootDomain, DSHeuristics: v, Issues: dsHeuristicsIssues(v)})
}

// expectedKDSPrincipal : principaux qui accèdent par défaut aux clés KDS.
func (d *Directory) expectedKDSPrincipal(sid winsec.SID) bool {
	switch sid.String() {
	case "S-1-5-18", "S-1-5-32-544", "S-1-5-9":
		return true
	}
	return d.isDomainRID(sid, 512, 516, 519) || forestTier0(sid)
}

// enrichKDSRootKeys évalue le descripteur de chaque clé racine KDS.
func enrichKDSRootKeys(snap *model.Snapshot, d *Directory) ([]KDSRootKey, []string) {
	out := []KDSRootKey{}
	var warnings []string
	if snap.Forest == nil {
		return out, nil
	}
	for _, k := range snap.Forest.KDSRootKeys {
		desc, err := winsec.ParseSecurityDescriptor(k.SecurityDescriptor)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("clé racine KDS %s : descripteur illisible : %v", k.Name, err))
			continue
		}
		key := KDSRootKey{Name: k.Name, DistinguishedName: k.DN, ForeignPrincipals: []string{}}
		if desc.HasUnprotectiveDACL() {
			key.ForeignPrincipals = []string{"tout le monde (DACL absente)"}
			out = append(out, key)
			continue
		}
		candidates := map[string]winsec.SID{}
		for _, a := range desc.DACL.ACEs {
			if a.Type.IsAllow() && !a.Type.IsCallback() && a.AppliesToObject() && !isPlaceholder(a.SID) {
				candidates[a.SID.String()] = a.SID
			}
		}
		if desc.Owner != nil && !isPlaceholder(*desc.Owner) {
			candidates[desc.Owner.String()] = *desc.Owner
		}
		var none winsec.GUID
		for _, sid := range candidates {
			if d.expectedKDSPrincipal(sid) {
				continue
			}
			tok := d.Token(sid)
			holds := func(s winsec.SID) bool { return tok[s.String()] }
			can := desc.Owner != nil && desc.Owner.Equal(sid)
			for _, m := range []winsec.AccessMask{winsec.RightDSReadProperty, winsec.RightWriteDACL, winsec.RightWriteOwner} {
				if ok, _ := desc.Evaluate(m, none, holds); ok {
					can = true
				}
			}
			if can {
				key.ForeignPrincipals = append(key.ForeignPrincipals, d.Lookup(sid).Name)
			}
		}
		sort.Strings(key.ForeignPrincipals)
		out = append(out, key)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, warnings
}

// weakCertMappings renvoie les valeurs de altSecurityIdentities dont le
// mappage de certificat est faible : émetteur et sujet, sujet seul, émetteur
// seul ou adresse RFC822. Les formes fortes (<SR>, <SKI>, <SHA1-PUKEY>) et les
// identités non X.509 (Kerberos:) ne sont pas retenues.
func weakCertMappings(values []string) []string {
	out := []string{}
	for _, v := range values {
		u := strings.ToUpper(strings.TrimSpace(v))
		if !strings.HasPrefix(u, "X509:") {
			continue
		}
		body := u[len("X509:"):]
		if strings.HasPrefix(body, "<SKI>") || strings.HasPrefix(body, "<SHA1-PUKEY>") || strings.Contains(body, "<SR>") {
			continue
		}
		if strings.HasPrefix(body, "<I>") || strings.HasPrefix(body, "<S>") || strings.HasPrefix(body, "<RFC822>") {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}
