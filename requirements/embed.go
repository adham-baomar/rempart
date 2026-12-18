// requirements/embed.go
//
// Tables d'exigences intégrées au binaire (référentiels CIS, etc.). Les points
// de contrôle ANSSI ne sont pas listés ici : ils sont déduits des références
// `references.anssi` des règles. internal/compliance charge et valide ces
// fichiers.
package requirementset

import "embed"

// FS contient les fichiers YAML d'exigences (« *.yaml »).
//
//go:embed *.yaml
var FS embed.FS
