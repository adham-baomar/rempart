// internal/compliance/scope.go

package compliance

import (
	"fmt"
	"strings"
)

// Coverage décrit ce que la matrice couvre réellement, compté dans la matrice
// elle-même pour que la mention de portée des rapports ne puisse pas dériver.
// Les exigences propres à Rempart (constats d'entreprise) n'en font pas partie.
func (m *Matrix) Coverage() string {
	if m == nil {
		return ""
	}
	var parts []string
	for _, f := range m.Frameworks {
		switch {
		case f.ID == ANSSIFramework:
			parts = append(parts, fmt.Sprintf("%d points de contrôle ANSSI Active Directory", f.Total))
		case strings.HasPrefix(f.ID, "cis-"):
			parts = append(parts, fmt.Sprintf("%d exigences du %s v%s", f.Total, f.Title, f.Version))
		}
	}
	if len(parts) < 2 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " et " + parts[len(parts)-1]
}
