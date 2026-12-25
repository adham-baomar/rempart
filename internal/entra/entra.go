// internal/entra/entra.go
//
// Corrélation hors ligne entre un export Entra ID (export-entra.ps1) et une
// collecte AD, par le SID d'origine des comptes synchronisés. Les constats
// sont hors catalogue : ils ne changent pas le score du domaine.
package entra

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// Script est le script d'export Microsoft Graph.
//
//go:embed export-entra.ps1
var Script []byte

const schema = "rempart-entra/1"

// Export est le fichier produit par le script.
type Export struct {
	Schema     string    `json:"schema"`
	TenantID   string    `json:"tenantId"`
	ExportedAt time.Time `json:"exportedAt"`
	Users      []User    `json:"users"`
	Roles      []Role    `json:"roles"`
	// MFA absent (null) : inscription non lue.
	MFA      []Registration `json:"mfa"`
	Warnings []string       `json:"warnings"`
}

// User est un compte Entra ID.
type User struct {
	ID      string `json:"id"`
	UPN     string `json:"userPrincipalName"`
	Enabled bool   `json:"accountEnabled"`
	Synced  bool   `json:"onPremisesSyncEnabled"`
	SID     string `json:"onPremisesSecurityIdentifier"`
}

// Role est un rôle d'annuaire détenu par un principal.
type Role struct {
	TemplateID string `json:"roleTemplateId"`
	Name       string `json:"roleName"`
	Principal  string `json:"principalId"`
	Eligible   bool   `json:"eligible"`
}

// Registration est l'inscription MFA d'un compte.
type Registration struct {
	ID         string `json:"id"`
	Registered bool   `json:"isMfaRegistered"`
}

// Parse lit l'export (avec ou sans BOM UTF-8).
func Parse(data []byte) (*Export, error) {
	var e Export
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &e); err != nil {
		return nil, fmt.Errorf("export Entra illisible : %w", err)
	}
	if e.Schema != schema {
		return nil, fmt.Errorf("export Entra : format %q inattendu (attendu %q, produit par « rempart entra script »)", e.Schema, schema)
	}
	if len(e.Users) == 0 {
		return nil, errors.New("export Entra : aucun compte")
	}
	return &e, nil
}

// cloudTier0 : rôles qui permettent de prendre tout le locataire.
var cloudTier0 = map[string]bool{
	"62e90394-69f5-4237-9190-012177145e10": true, // Global Administrator
	"e8611ab8-c189-46e8-94e1-60213ab1f814": true, // Privileged Role Administrator
	"7be44c8a-adaf-4e2a-84d6-ab2649e08a13": true, // Privileged Authentication Administrator
}

// privileged : autres rôles d'administration suivis.
var privileged = map[string]bool{
	"194ae4cb-b126-40b2-bd5b-6091b380977d": true, // Security Administrator
	"29232cdf-9323-42fd-ade2-1d097af3e4de": true, // Exchange Administrator
	"f28a1f50-f6e7-4571-818b-6a12f2af6b6c": true, // SharePoint Administrator
	"fe930be7-5e62-47db-91af-98c3a49a38b1": true, // User Administrator
	"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": true, // Application Administrator
	"158c047a-c907-4556-b7ef-446551a6b5f7": true, // Cloud Application Administrator
	"c4e39bd9-1100-46d3-8c65-fb160da0071f": true, // Authentication Administrator
	"b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": true, // Conditional Access Administrator
	"8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": true, // Hybrid Identity Administrator
	"3a2c62db-5318-420d-8d74-23affee5d9d5": true, // Intune Administrator
	"729827e3-9c14-49f7-bb1b-9608f156bbb8": true, // Helpdesk Administrator
}

// Finding est un constat de corrélation.
type Finding struct {
	ID          string   `json:"id"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Objects     []string `json:"objects"`
	Remediation string   `json:"remediation"`
}

// Report est le résultat de la corrélation.
type Report struct {
	Domain      string    `json:"domain"`
	TenantID    string    `json:"tenantId"`
	ExportedAt  time.Time `json:"exportedAt"`
	CollectedAt time.Time `json:"collectedAt"`
	Users       int       `json:"entraUsers"`
	Synced      int       `json:"synced"`
	Matched     int       `json:"matched"`
	// Unmatched : comptes synchronisés absents de cette collecte AD.
	Unmatched   []string  `json:"unmatched"`
	RoleHolders int       `json:"roleHolders"`
	Findings    []Finding `json:"findings"`
	// Unchecked : contrôles impossibles avec cet export.
	Unchecked []string `json:"unchecked"`
}

// Analyze rapproche l'export de la collecte.
func Analyze(e *Export, snap *model.Snapshot, er *enrich.Result) *Report {
	r := &Report{Domain: snap.Domain.DNSName, TenantID: e.TenantID, ExportedAt: e.ExportedAt,
		CollectedAt: snap.Meta.StartedAt, Users: len(e.Users), Unmatched: []string{},
		Findings: []Finding{}, Unchecked: append([]string{}, e.Warnings...)}

	accounts := map[string]winsec.SID{}
	for _, u := range snap.Users {
		accounts[u.SID.String()] = u.SID
	}
	roles := map[string][]string{} // identifiant Entra -> rôles suivis
	top := map[string]bool{}
	for _, role := range e.Roles {
		id := strings.ToLower(role.TemplateID)
		if !cloudTier0[id] && !privileged[id] {
			continue
		}
		name := role.Name
		if role.Eligible {
			name += " (éligible)"
		}
		if !slices.Contains(roles[role.Principal], name) {
			roles[role.Principal] = append(roles[role.Principal], name)
		}
		top[role.Principal] = top[role.Principal] || cloudTier0[id]
	}
	mfa := map[string]bool{}
	for _, m := range e.MFA {
		mfa[m.ID] = m.Registered
	}

	var syncedTop, syncedOther, takeover, syncedTier0, noMFA, drift []string
	users := slices.Clone(e.Users)
	sort.Slice(users, func(i, j int) bool { return strings.ToLower(users[i].UPN) < strings.ToLower(users[j].UPN) })
	for _, u := range users {
		held := roles[u.ID]
		slices.Sort(held)
		list := strings.Join(held, ", ")
		if len(held) > 0 {
			r.RoleHolders++
			if registered, ok := mfa[u.ID]; ok && !registered && u.Enabled {
				noMFA = append(noMFA, fmt.Sprintf("%s : %s", u.UPN, list))
			}
		}
		if !u.Synced {
			continue
		}
		r.Synced++
		sid, known := accounts[u.SID]
		if !known {
			r.Unmatched = append(r.Unmatched, u.UPN)
			continue
		}
		r.Matched++
		p := er.Directory.Lookup(sid)
		if len(held) > 0 {
			line := fmt.Sprintf("%s (AD : %s) : %s", u.UPN, p.Name, list)
			if top[u.ID] {
				syncedTop = append(syncedTop, line)
			} else {
				syncedOther = append(syncedOther, line)
			}
			if c := er.Controllers(u.SID); len(c) > 0 {
				takeover = append(takeover, fmt.Sprintf("%s (%s) : %d compte(s) AD peuvent en prendre le contrôle, par exemple %s",
					u.UPN, list, len(c), strings.Join(c[0].Path, " → ")))
			}
		}
		if p.Privileged {
			syncedTier0 = append(syncedTier0, fmt.Sprintf("%s (AD : %s)", u.UPN, p.Name))
		}
		if !p.Enabled && u.Enabled {
			drift = append(drift, fmt.Sprintf("%s (AD : %s désactivé)", u.UPN, p.Name))
		}
	}

	add := func(id, severity, title, remediation string, objects []string) {
		if len(objects) > 0 {
			r.Findings = append(r.Findings, Finding{ID: id, Severity: severity, Title: title, Objects: objects, Remediation: remediation})
		}
	}
	const cloudOnly = "Attribuer le rôle à un compte d'administration créé dans Entra ID (non synchronisé), protégé par une MFA résistante à l'hameçonnage, puis retirer le rôle du compte synchronisé."
	add("RMP-ENTRA-001", "critical", "Compte AD synchronisé titulaire d'un rôle qui contrôle le locataire", cloudOnly, syncedTop)
	add("RMP-ENTRA-002", "critical", "Administrateur cloud dont le compte AD peut être pris par des comptes non privilégiés",
		"Retirer les droits du chemin indiqué dans l'AD, puis passer l'administration cloud sur un compte non synchronisé.", takeover)
	add("RMP-ENTRA-003", "high", "Compte privilégié de l'AD synchronisé vers Entra ID",
		"Exclure les comptes et groupes du Tier 0 de la synchronisation (filtrage par UO dans Entra Connect).", syncedTier0)
	add("RMP-ENTRA-004", "high", "Autre rôle d'administration porté par un compte synchronisé", cloudOnly, syncedOther)
	add("RMP-ENTRA-005", "high", "Administrateur cloud sans méthode MFA inscrite",
		"Inscrire une méthode MFA résistante à l'hameçonnage et l'exiger par une stratégie d'accès conditionnel.", noMFA)
	add("RMP-ENTRA-006", "medium", "Compte désactivé dans l'AD mais actif dans Entra ID",
		"Vérifier la synchronisation (dernier cycle, filtrage) et désactiver le compte dans Entra ID.", drift)
	if e.MFA == nil {
		r.Unchecked = append(r.Unchecked, "RMP-ENTRA-005 non évalué : l'export ne contient pas l'inscription MFA.")
	}
	return r
}
