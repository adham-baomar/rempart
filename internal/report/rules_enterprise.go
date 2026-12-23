// internal/report/rules_enterprise.go
//
// Documentation des constats d'entreprise, à la suite des règles
// (« rempart rules », docs/RULES.md).
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/adham-baomar/rempart/internal/rules"
)

// WriteEnterpriseText liste les constats d'entreprise.
func WriteEnterpriseText(w io.Writer, rs []*rules.Rule) error {
	var b strings.Builder
	b.WriteString("\nConstats d'entreprise (rempart merge)\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "  %-13s %-9s %s\n", r.ID, r.Severity, r.Title)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteEnterpriseMarkdown documente les constats d'entreprise.
func WriteEnterpriseMarkdown(w io.Writer, rs []*rules.Rule) error {
	var b strings.Builder
	b.WriteString("## Constats d'entreprise (`rempart merge`)\n\n")
	b.WriteString("Ils portent sur les approbations entre forêts : hors du score des domaines, ")
	b.WriteString("mais couverts par `--exceptions` et `--matrix-csv`.\n\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "### %s\n\n**%s**\n\n", r.ID, r.Title)
		fmt.Fprintf(&b, "| | |\n|---|---|\n| Sévérité | %s |\n", severityLabel[r.Severity])
		if refs := references(r); refs != "" {
			fmt.Fprintf(&b, "| Références | %s |\n", refs)
		}
		fmt.Fprintf(&b, "\n%s\n\n**Correction** : %s\n\n", strings.TrimSpace(r.Description), strings.TrimSpace(r.Remediation.Summary))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
