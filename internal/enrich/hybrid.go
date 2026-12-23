// internal/enrich/hybrid.go
//
// Traces d'un environnement hybride (Microsoft Entra ID) visibles dans l'annuaire,
// sans jamais interroger le cloud (v2.0-beta, étape 3B). Collection
// hybrid_assets, un objet par compte repéré :
//
//   - sync : compte de synchronisation d'Entra Connect (MSOL_<hex>, AAD_<hex>) ou
//     d'Entra Cloud Sync (Sync_<serveur>_<hex>). Il lit l'annuaire pour le
//     compte du locataire (et, avec la synchronisation des hachages, réplique
//     les secrets, droits équivalents à DCSync) : c'est un actif Tier 0, comme
//     le serveur qui l'héberge. La description du compte, écrite à
//     l'installation, nomme ce serveur (« running on computer <HÔTE> »).
//   - sso : compte ordinateur AZUREADSSOACC$ de la connexion unique fluide
//     (Seamless SSO). Sa clé Kerberos protège les tickets des utilisateurs du
//     locataire : Microsoft recommande de la renouveler tous les 30 jours.
//   - adfs : compte de service d'AD FS, reconnu par un SPN dont l'hôte commence
//     par « adfs » ou « sts » (heuristique : un autre nom de service n'est pas vu).
//
// Seul l'annuaire est lu : l'état du locataire (jonction, authentification
// directe, fédération) reste hors de portée.
package enrich

import (
	"regexp"
	"strings"

	"github.com/adham-baomar/rempart/internal/model"
)

// Rôles d'un actif hybride.
const (
	HybridSync = "sync"
	HybridSSO  = "sso"
	HybridADFS = "adfs"
)

// HybridAsset est un compte lié à Entra ID.
type HybridAsset struct {
	Name string `json:"name" expr:"name"`
	Role string `json:"role" expr:"role"`
	DN   string `json:"dn" expr:"dn"`
	// AccountKind : user, computer ou msa.
	AccountKind     string `json:"accountKind" expr:"accountKind"`
	Enabled         bool   `json:"enabled" expr:"enabled"`
	Privileged      bool   `json:"privileged" expr:"privileged"`
	PasswordAgeDays int    `json:"passwordAgeDays" expr:"passwordAgeDays"`
	DCSync          bool   `json:"dcsync" expr:"dcsync"`
	// TierKnown : l'UO Tier 0 existe (sinon le tier d'un compte est inconnu).
	TierKnown bool `json:"tierKnown" expr:"tierKnown"`
	// InTier0 : compte rangé dans une UO Tier 0.
	InTier0 bool `json:"inTier0" expr:"inTier0"`
	// Host : serveur nommé par la description du compte de synchronisation ;
	// HostFound : ce serveur existe dans l'annuaire ; HostInTier0 : il est Tier 0
	// (UO Tier 0, ou contrôleur de domaine).
	Host        string `json:"host" expr:"host"`
	HostFound   bool   `json:"hostFound" expr:"hostFound"`
	HostInTier0 bool   `json:"hostInTier0" expr:"hostInTier0"`
	// SPN : SPN qui a fait reconnaître un compte AD FS.
	SPN string `json:"spn" expr:"spn"`
}

var (
	syncAccount = regexp.MustCompile(`(?i)^(?:MSOL_[0-9a-f]+|AAD_[0-9a-f]+|Sync_.+_[0-9a-f]+)$`)
	syncHost    = regexp.MustCompile(`(?i)running on computer\s+([A-Za-z0-9_.-]+)`)
	adfsSPN     = regexp.MustCompile(`(?i)^(?:host|http)/(?:adfs|sts)[a-z0-9.-]*$`)
)

// enrichHybrid repère les comptes hybrides. Il s'appuie sur les arêtes de
// contrôle (droit DCSync) et sur le tiering.
func enrichHybrid(snap *model.Snapshot, r *Result) []HybridAsset {
	out := []HybridAsset{}
	tiering := r.Tiering
	tierKnown := tiering != nil && len(tiering.Tier0OUs) > 0
	dcsync := map[string]bool{}
	for _, e := range r.ControlEdges {
		if e.Trustee == nil || e.Target == nil || e.Target.Kind != KindDomain {
			continue
		}
		for _, right := range e.Rights {
			if right == CtlDCSync {
				dcsync[e.Trustee.SID] = true
			}
		}
	}
	inT0 := func(dn string) bool { return tierKnown && tiering.TierOf(dn) == 0 }
	hosts := map[string]Computer{}
	for _, c := range r.Computers {
		hosts[strings.ToLower(strings.TrimSuffix(c.SAMAccountName, "$"))] = c
	}
	desc := map[string]string{}
	for _, u := range snap.Users {
		desc[u.SID.String()] = u.Description
	}

	add := func(a Account, role, kind string) *HybridAsset {
		h := HybridAsset{Name: a.SAMAccountName, Role: role, DN: a.DistinguishedName, AccountKind: kind,
			Enabled: a.Enabled, Privileged: a.Privileged, PasswordAgeDays: a.PasswordAgeDays,
			DCSync: dcsync[a.SID], TierKnown: tierKnown, InTier0: inT0(a.DistinguishedName)}
		out = append(out, h)
		return &out[len(out)-1]
	}
	for _, u := range r.Users {
		switch {
		case syncAccount.MatchString(u.SAMAccountName):
			h := add(u.Account, HybridSync, u.Kind)
			if m := syncHost.FindStringSubmatch(desc[u.SID]); m != nil {
				h.Host = strings.ToUpper(strings.SplitN(m[1], ".", 2)[0])
				if c, ok := hosts[strings.ToLower(h.Host)]; ok {
					h.HostFound = true
					h.HostInTier0 = c.UserAccountControl&model.UACServerTrustAccount != 0 || inT0(c.DistinguishedName)
				}
			}
		default:
			for _, spn := range u.ServicePrincipalNames {
				if adfsSPN.MatchString(spn) {
					h := add(u.Account, HybridADFS, u.Kind)
					h.SPN = spn
					break
				}
			}
		}
	}
	for _, c := range r.Computers {
		if strings.EqualFold(c.SAMAccountName, "AZUREADSSOACC$") {
			add(c.Account, HybridSSO, KindComputerAccount)
		}
	}
	return out
}

// KindComputerAccount : nature d'un compte ordinateur dans HybridAsset.
const KindComputerAccount = "computer"
