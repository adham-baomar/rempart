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
