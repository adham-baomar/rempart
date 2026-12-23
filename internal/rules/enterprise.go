// internal/rules/enterprise.go
//
// Catalogue des constats d'entreprise (RMP-ENT) de « rempart merge ». Leur
// détection est écrite en Go ; rules/enterprise/*.yaml porte le titre, la
// gravité, les références et la remédiation, pour que les exceptions et la
// matrice de conformité les traitent comme des règles.
package rules

import (
	"bytes"
	"fmt"
	"io/fs"
	"strings"

	"go.yaml.in/yaml/v3"

	ruleset "github.com/adham-baomar/rempart/rules"
)

// EnterprisePrefix préfixe les identifiants des constats d'entreprise.
const EnterprisePrefix = "RMP-ENT-"

// IsEnterprise indique si l'identifiant est celui d'un constat d'entreprise.
func IsEnterprise(id string) bool { return strings.HasPrefix(id, EnterprisePrefix) }

// LoadEnterprise charge le catalogue d'entreprise, dans l'ordre des identifiants.
func LoadEnterprise() ([]*Rule, error) {
	files, err := yamlFiles(ruleset.Enterprise)
	if err != nil {
		return nil, err
	}
	out := make([]*Rule, 0, len(files))
	for _, name := range files {
		data, err := fs.ReadFile(ruleset.Enterprise, name)
		if err != nil {
			return nil, err
		}
		r := &Rule{}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(r); err != nil {
			return nil, fmt.Errorf("%s : %w", name, err)
		}
		if !IsEnterprise(r.ID) || r.Title == "" || r.Severity == "" || r.Remediation.Summary == "" {
			return nil, fmt.Errorf("%s : constat d'entreprise incomplet", name)
		}
		r.Source = "builtin:" + name
		r.Target.Requires = []string{"ldap"}
		out = append(out, r)
	}
	return out, nil
}
