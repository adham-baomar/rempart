// internal/enrich/pso.go
//
// Stratégies de mot de passe affinées (PSO) : PSO effective (résultante) de
// chaque compte utilisateur et comparaison avec la politique par défaut du
// domaine.
//
// Calcul de la PSO résultante, comme msDS-ResultantPSO ([MS-ADTS]
// §3.1.1.4.5.36) :
//  1. parmi les PSO qui visent directement le compte (msDS-PSOAppliesTo),
//     celle de plus petite priorité (msDS-PasswordSettingsPrecedence) ;
//  2. à défaut, parmi les PSO qui visent un groupe de sécurité global dont le
//     compte est membre (directement, par imbrication ou par son groupe
//     principal), celle de plus petite priorité ;
//  3. à priorité égale, celle de plus petit objectGUID ;
//  4. à défaut, la politique par défaut du domaine.
//
// Les PSO visant un groupe local de domaine, universel ou de distribution
// sont ignorées par Windows, et donc ici. Les PSO ne s'appliquent pas aux
// comptes ordinateurs.
package enrich

import (
	"bytes"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// PasswordPolicy est une PSO enrichie (collection password_policies).
type PasswordPolicy struct {
	Name              string `json:"name" expr:"name"`
	DistinguishedName string `json:"distinguishedName" expr:"distinguishedName"`
	// Readable : paramètres lus (sinon tous les champs numériques valent 0).
	Readable             bool `json:"readable" expr:"readable"`
	Precedence           int  `json:"precedence" expr:"precedence"`
	MinPasswordLength    int  `json:"minPasswordLength" expr:"minPasswordLength"`
	PasswordHistory      int  `json:"passwordHistory" expr:"passwordHistory"`
	MaxPasswordAgeDays   int  `json:"maxPasswordAgeDays" expr:"maxPasswordAgeDays"` // 0 : n'expire jamais
	Complexity           bool `json:"complexity" expr:"complexity"`
	ReversibleEncryption bool `json:"reversibleEncryption" expr:"reversibleEncryption"`
	LockoutThreshold     int  `json:"lockoutThreshold" expr:"lockoutThreshold"` // 0 : jamais verrouillé
	// AppliesTo : noms des comptes et groupes visés par la PSO.
	AppliesTo []string `json:"appliesTo" expr:"appliesTo"`
	// Accounts : comptes actifs dont c'est la PSO résultante ;
	// PrivilegedAccounts : ceux d'entre eux qui sont privilégiés (Tier 0).
	Accounts           []string `json:"accounts" expr:"accounts"`
	PrivilegedAccounts []string `json:"privilegedAccounts" expr:"privilegedAccounts"`
	// WeakerThanDomain : longueur minimale plus courte, complexité ou
	// chiffrement non réversible abandonnés par rapport à la politique du
	// domaine.
	WeakerThanDomain bool `json:"weakerThanDomain" expr:"weakerThanDomain"`
}

// weakerThan compare les exigences de robustesse d'une PSO à la politique du
// domaine. Le verrouillage n'en fait pas partie : une PSO peut le désactiver
// volontairement pour des comptes de service (voir RMP-PROTO-009).
func weakerThan(p model.PasswordSettings, dom model.PasswordPolicy) bool {
	return p.MinLength < dom.MinLength ||
		(dom.Complexity() && !p.Complexity) ||
		(p.Reversible && !dom.ReversibleEncryption())
}

// enrichPSO renvoie les PSO enrichies et complète les comptes (PSO résultante
// et politique effective). users et computers sont modifiés en place ; les
// ordinateurs gardent la politique du domaine.
func enrichPSO(snap *model.Snapshot, d *Directory, users []User, computers []Computer) []PasswordPolicy {
	dom := snap.Domain.PasswordPolicy
	for i := range users {
		setEffective(&users[i].Account, nil, dom)
	}
	for i := range computers {
		setEffective(&computers[i].Account, nil, dom)
	}
	out := make([]PasswordPolicy, 0, len(snap.PasswordSettings))
	if len(snap.PasswordSettings) == 0 {
		return out
	}

	// Groupes de sécurité globaux, seuls pris en compte par Windows.
	globalGroups := map[string]bool{}
	for _, g := range snap.Groups {
		if g.Security && g.Scope == "global" {
			globalGroups[g.SID.String()] = true
		}
	}
	// Cibles de chaque PSO, par SID (DN résolu via l'annuaire).
	targets := make([]map[string]bool, len(snap.PasswordSettings))
	for i, p := range snap.PasswordSettings {
		targets[i] = map[string]bool{}
		for _, dn := range p.AppliesTo {
			if sid, ok := d.resolveDN(dn); ok {
				targets[i][sid] = true
			}
		}
	}
	better := func(a, b int) bool { // a l'emporte-t-elle sur b ?
		pa, pb := snap.PasswordSettings[a], snap.PasswordSettings[b]
		if pa.Precedence != pb.Precedence {
			return pa.Precedence < pb.Precedence
		}
		return bytes.Compare(pa.GUID[:], pb.GUID[:]) < 0
	}
	accounts := make([][]string, len(snap.PasswordSettings))
	privileged := make([][]string, len(snap.PasswordSettings))
	for i := range users {
		a := &users[i].Account
		best := -1
		for j := range snap.PasswordSettings {
			if snap.PasswordSettings[j].Readable && targets[j][a.SID] && (best < 0 || better(j, best)) {
				best = j
			}
		}
		if best < 0 {
			for _, g := range d.GroupsOf(a.SID) {
				if !globalGroups[g] {
					continue
				}
				for j := range snap.PasswordSettings {
					if snap.PasswordSettings[j].Readable && targets[j][g] && (best < 0 || better(j, best)) {
						best = j
					}
				}
			}
		}
		if best < 0 {
			continue
		}
		p := snap.PasswordSettings[best]
		setEffective(a, &p, dom)
		if a.Enabled {
			accounts[best] = append(accounts[best], a.SAMAccountName)
			if a.Privileged {
				privileged[best] = append(privileged[best], a.SAMAccountName)
			}
		}
	}

	for i, p := range snap.PasswordSettings {
		ep := PasswordPolicy{
			Name: p.Name, DistinguishedName: p.DN, Readable: p.Readable, Precedence: p.Precedence,
			MinPasswordLength: p.MinLength, PasswordHistory: p.HistoryLength,
			MaxPasswordAgeDays: int(p.MaxAge / (24 * time.Hour)),
			Complexity:         p.Complexity, ReversibleEncryption: p.Reversible, LockoutThreshold: p.LockoutThreshold,
			AppliesTo: []string{}, Accounts: nonNil(accounts[i]), PrivilegedAccounts: nonNil(privileged[i]),
			WeakerThanDomain: p.Readable && weakerThan(p, dom),
		}
		for _, dn := range p.AppliesTo {
			ep.AppliesTo = append(ep.AppliesTo, d.nameOfDN(dn))
		}
		sort.Strings(ep.AppliesTo)
		sort.Strings(ep.Accounts)
		sort.Strings(ep.PrivilegedAccounts)
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Precedence != out[j].Precedence {
			return out[i].Precedence < out[j].Precedence
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// setEffective renseigne la politique de mot de passe effective d'un compte :
// celle de la PSO p, ou celle du domaine si p est nil.
func setEffective(a *Account, p *model.PasswordSettings, dom model.PasswordPolicy) {
	if p == nil {
		a.PSO = ""
		a.EffectiveMinPasswordLength = dom.MinLength
		a.EffectiveComplexity = dom.Complexity()
		a.EffectiveReversibleEncryption = dom.ReversibleEncryption()
		a.WeakerPasswordPolicy = false
		return
	}
	a.PSO = p.Name
	a.EffectiveMinPasswordLength = p.MinLength
	a.EffectiveComplexity = p.Complexity
	a.EffectiveReversibleEncryption = p.Reversible
	a.WeakerPasswordPolicy = weakerThan(*p, dom)
}

// nameOfDN renvoie le nom d'un principal à partir de son DN, ou le RDN si le
// principal n'a pas été collecté.
func (d *Directory) nameOfDN(dn string) string {
	if sid, ok := d.resolveDN(dn); ok {
		if p := d.bySID[sid]; p != nil && p.Name != "" {
			return p.Name
		}
	}
	rdn, _, _ := strings.Cut(dn, ",")
	if len(rdn) > 3 && strings.EqualFold(rdn[:3], "CN=") {
		return rdn[3:]
	}
	return dn
}
