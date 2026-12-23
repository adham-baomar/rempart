// internal/enrich/msa.go
//
// Comptes de service gérés de groupe (gMSA) et délégués (dMSA) : qui peut
// récupérer leur mot de passe (collection managed_service_accounts).
//
// Le mot de passe d'un gMSA ou d'un dMSA est calculé par les contrôleurs de
// domaine et remis, par l'attribut construit msDS-ManagedPassword, à tout
// principal autorisé par la DACL de msDS-GroupMSAMembership
// (PrincipalsAllowedToRetrieveManagedPassword). Ces principaux disposent donc
// du compte de service : ses droits, ses appartenances, ses accès aux
// serveurs où il tourne. Dans les chemins de contrôle (controls.go), chaque
// lecteur non privilégié reçoit une arête ReadGMSAPassword vers le compte.
//
// Les lecteurs attendus sont les ordinateurs qui exécutent le service (ou un
// groupe qui ne contient qu'eux). Sont signalés :
//   - un principal ouvert à tous (Domain Users, Domain Computers,
//     Authenticated Users…) : n'importe quel compte, y compris un compte
//     ordinateur créé grâce à MachineAccountQuota, obtient le mot de passe ;
//   - un principal hors Tier 0 autorisé sur un compte rangé dans le Tier 0 ;
//   - un compte utilisateur désigné directement : une personne peut alors
//     utiliser le compte de service à sa guise, hors de tout serveur.
//
// Le mot de passe lui-même n'est jamais lu : seul le descripteur
// msDS-GroupMSAMembership est collecté (source ldap_msa).
package enrich

import (
	"sort"

	"github.com/adham-baomar/rempart/internal/model"
)

// MSAReader est un principal autorisé à récupérer le mot de passe géré.
type MSAReader struct {
	Name       string `json:"name" expr:"name"`
	SID        string `json:"sid" expr:"sid"`
	Kind       string `json:"kind" expr:"kind"` // user, msa, computer, group, well_known, unknown
	Tier       string `json:"tier" expr:"tier"`
	Privileged bool   `json:"privileged" expr:"privileged"`
	OpenToAll  bool   `json:"openToAll" expr:"openToAll"`
	Enabled    bool   `json:"enabled" expr:"enabled"`
}

// ManagedServiceAccount est un gMSA ou un dMSA avec les lecteurs de son mot de passe.
type ManagedServiceAccount struct {
	SAMAccountName    string   `json:"sAMAccountName" expr:"sAMAccountName"`
	DistinguishedName string   `json:"distinguishedName" expr:"distinguishedName"`
	SID               string   `json:"sid" expr:"sid"`
	MSAKind           string   `json:"msaKind" expr:"msaKind"` // gmsa ou dmsa
	Enabled           bool     `json:"enabled" expr:"enabled"`
	Privileged        bool     `json:"privileged" expr:"privileged"`
	PrivilegedVia     []string `json:"privilegedVia" expr:"privilegedVia"`
	Tier              string   `json:"tier" expr:"tier"`
	// ServicePrincipalNames : SPN du compte (services qu'il fait tourner).
	ServicePrincipalNames []string `json:"servicePrincipalNames" expr:"servicePrincipalNames"`
	// MembershipKnown : msDS-GroupMSAMembership a été lu et décodé. Faux si
	// l'attribut est absent (aucun lecteur) ou illisible.
	MembershipKnown bool        `json:"membershipKnown" expr:"membershipKnown"`
	ReaderDetails   []MSAReader `json:"readerDetails" expr:"readerDetails"`
	// Readers : noms de tous les lecteurs, privilégiés compris.
	Readers []string `json:"readers" expr:"readers"`
	// OpenReaders : lecteurs ouverts à tous.
	OpenReaders []string `json:"openReaders" expr:"openReaders"`
	// OutsideTier0Readers : lecteurs ni privilégiés ni rangés dans le Tier 0
	// (ouverts à tous exclus : voir OpenReaders).
	OutsideTier0Readers []string `json:"outsideTier0Readers" expr:"outsideTier0Readers"`
	// UserReaders : comptes utilisateur (hors comptes de service gérés)
	// actifs désignés directement comme lecteurs.
	UserReaders []string `json:"userReaders" expr:"userReaders"`
}

// enrichMSAs construit la collection managed_service_accounts. Les comptes,
// ordinateurs et groupes doivent déjà porter leur tier (applyTiers).
// Un descripteur illisible laisse MembershipKnown à faux ; ControlEdges le
// signale dans les avertissements.
func enrichMSAs(snap *model.Snapshot, d *Directory, users []User, computers []Computer, groups []Group) []ManagedServiceAccount {
	tiers := map[string]string{}
	kinds := map[string]string{}
	for _, u := range users {
		tiers[u.SID], kinds[u.SID] = u.Tier, u.Kind
	}
	for _, c := range computers {
		tiers[c.SID], kinds[c.SID] = c.Tier, c.Kind
	}
	for _, g := range groups {
		tiers[g.SID] = g.Tier
	}
	byKey := map[string]User{}
	for _, u := range users {
		byKey[u.SID] = u
	}

	out := []ManagedServiceAccount{}
	for _, mu := range snap.Users {
		if mu.ManagedServiceAccount != "gmsa" && mu.ManagedServiceAccount != "dmsa" {
			continue
		}
		u := byKey[mu.SID.String()]
		m := ManagedServiceAccount{
			SAMAccountName: mu.SAMAccountName, DistinguishedName: mu.DN, SID: mu.SID.String(),
			MSAKind: mu.ManagedServiceAccount, Enabled: mu.Enabled,
			Privileged: u.Privileged, PrivilegedVia: nonNil(u.PrivilegedVia), Tier: u.Tier,
			ServicePrincipalNames: nonNil(mu.ServicePrincipalNames),
			ReaderDetails:         []MSAReader{}, Readers: []string{}, OpenReaders: []string{},
			OutsideTier0Readers: []string{}, UserReaders: []string{},
		}
		if len(mu.GroupMSAMembership) > 0 {
			if readers, err := d.msaReaders(mu.GroupMSAMembership); err == nil {
				m.MembershipKnown = true
				for _, p := range readers {
					r := MSAReader{Name: p.Name, SID: p.SID, Kind: p.Kind, Tier: tiers[p.SID],
						Privileged: p.Privileged || forestTier0(p.sid), OpenToAll: p.LowPrivileged, Enabled: p.Enabled}
					if k := kinds[p.SID]; k != "" {
						r.Kind = k
					}
					if r.Privileged {
						r.Tier = Tier0
					}
					m.ReaderDetails = append(m.ReaderDetails, r)
					m.Readers = append(m.Readers, r.Name)
					switch {
					case r.OpenToAll:
						m.OpenReaders = append(m.OpenReaders, r.Name)
					case r.Tier != Tier0:
						m.OutsideTier0Readers = append(m.OutsideTier0Readers, r.Name)
					}
					if r.Kind == AccountUser && r.Enabled {
						m.UserReaders = append(m.UserReaders, r.Name)
					}
				}
			}
		}
		sort.Slice(m.ReaderDetails, func(i, j int) bool { return m.ReaderDetails[i].Name < m.ReaderDetails[j].Name })
		for _, l := range [][]string{m.Readers, m.OpenReaders, m.OutsideTier0Readers, m.UserReaders} {
			sort.Strings(l)
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SAMAccountName < out[j].SAMAccountName })
	return out
}
