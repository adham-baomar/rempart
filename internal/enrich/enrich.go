// internal/enrich/enrich.go
//
// Point d'entrée de l'enrichissement : à partir d'un snapshot brut, il produit
// les collections normalisées qu'évaluent les règles YAML. Il ne fait aucun
// accès réseau : l'analyse peut tourner hors ligne, sur un autre poste que la
// collecte.
package enrich

import (
	"time"

	"github.com/adham75/rempart/internal/model"
)

// Result regroupe les données enrichies d'un snapshot.
type Result struct {
	Directory *Directory
	Schema    *model.SchemaIndex
	// Templates et Authorities sont vides si AD CS est absent ou non collecté
	// (voir Snapshot.Meta.Sources pour distinguer les deux cas).
	Domains     []Domain
	Users       []User
	Computers   []Computer
	Accounts    []Account // Users et Computers sous leur forme commune
	Groups      []Group
	Templates   []Template
	Authorities []Authority
	Trusts      []Trust
	// PasswordPolicies : PSO enrichies (vide si aucune ou non collectées).
	PasswordPolicies []PasswordPolicy
	// ControlEdges et ControlPaths : contrôle des objets via leurs ACL (vides
	// si les descripteurs de sécurité n'ont pas été collectés).
	ControlEdges []ControlEdge
	ControlPaths []ControlPath
	// Examined remplace, pour une collection, le nombre d'objets examinés
	// affiché (control_paths : objets dont la DACL a été analysée).
	Examined map[string]int
	// Warnings signale les données illisibles ignorées (descripteur corrompu…).
	Warnings []string
}

// Build enrichit un snapshot. now sert aux calculs d'expiration (date de la
// collecte en général, pour qu'un rapport rejoué plus tard reste identique).
func Build(snap *model.Snapshot, now time.Time) *Result {
	r := &Result{
		Directory: NewDirectory(snap),
		Schema:    snap.Schema.Index(),
	}
	r.Domains = enrichDomain(snap.Domain)
	r.Users, r.Computers, r.Groups = enrichAccounts(snap, r.Directory, now)
	r.PasswordPolicies = enrichPSO(snap, r.Directory, r.Users, r.Computers)
	r.Accounts = Accounts(r.Users, r.Computers)
	r.Trusts = enrichTrusts(snap.Trusts, now)
	r.Templates, r.Authorities, r.Warnings = enrichADCS(snap.ADCS, r.Directory, now)
	var warns []string
	var examined int
	r.ControlEdges, examined, warns = r.Directory.ControlEdges(snap, r.Schema)
	r.Examined = map[string]int{"control_paths": examined}
	r.Warnings = append(r.Warnings, warns...)
	r.ControlPaths = r.Directory.ControlPaths(r.ControlEdges)
	if r.ControlPaths == nil {
		r.ControlPaths = []ControlPath{}
	}
	return r
}
