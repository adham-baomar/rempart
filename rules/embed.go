// rules/embed.go
//
// Règles intégrées au binaire. Toute règle YAML placée sous ad/ ou adcs/ est
// embarquée à la compilation ; internal/rules la charge et la valide.
package ruleset

import "embed"

// FS contient les règles intégrées (chemins « ad/… » et « adcs/… »).
//
//go:embed ad adcs
var FS embed.FS

// Enterprise contient la description des constats d'entreprise (RMP-ENT) :
// hors du catalogue évalué par le moteur, qui ne voit qu'un domaine.
//
//go:embed enterprise
var Enterprise embed.FS
