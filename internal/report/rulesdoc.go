// internal/report/rulesdoc.go
//
// Catalogue des règles : liste texte (« rempart rules ») et documentation
// Markdown (« rempart rules --format markdown », qui produit docs/RULES.md).
// La documentation est générée à partir des YAML intégrés : un test vérifie
// que docs/RULES.md est à jour, si bien qu'elle ne peut pas diverger du code.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/scoring"
)

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

var severityLabel = map[string]string{
	"critical": "critique", "high": "élevée", "medium": "moyenne", "low": "faible", "info": "information",
}

// sortRules range les règles par catégorie (ordre du score), sévérité puis identifiant.
func sortRules(rs []*rules.Rule) []*rules.Rule {
	catRank := map[string]int{}
	for i, c := range scoring.Categories {
		catRank[c.ID] = i
	}
	out := append([]*rules.Rule(nil), rs...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if catRank[a.Category] != catRank[b.Category] {
			return catRank[a.Category] < catRank[b.Category]
		}
		if severityRank[a.Severity] != severityRank[b.Severity] {
			return severityRank[a.Severity] < severityRank[b.Severity]
		}
		return a.ID < b.ID
	})
	return out
}

func categoryLabel(id string) string {
	for _, c := range scoring.Categories {
		if c.ID == id {
			return c.Label
		}
	}
	return id
}

// WriteRulesText écrit une ligne par règle.
func WriteRulesText(w io.Writer, rs []*rules.Rule) error {
	var b strings.Builder
	cat := ""
	for _, r := range sortRules(rs) {
		if r.Category != cat {
			if cat != "" {
				b.WriteByte('\n')
			}
			cat = r.Category
			fmt.Fprintf(&b, "%s\n", categoryLabel(cat))
		}
		fmt.Fprintf(&b, "  %-13s %-9s %s  [%s]\n", r.ID, r.Severity, r.Title, strings.Join(r.Target.Requires, ", "))
	}
	fmt.Fprintf(&b, "\n%d règles\n", len(rs))
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteRulesMarkdown écrit la documentation des règles.
func WriteRulesMarkdown(w io.Writer, rs []*rules.Rule) error {
	sorted := sortRules(rs)
	var b strings.Builder
	b.WriteString("<!-- docs/RULES.md : généré par « rempart rules --format markdown », ne pas modifier à la main. -->\n\n")
	b.WriteString("# Règles de Rempart\n\n")
	fmt.Fprintf(&b, "%d règles intégrées. Chaque règle est un fichier YAML de `rules/` ; ", len(rs))
	b.WriteString("une règle de même identifiant passée avec `--rules-dir` remplace la règle intégrée.\n\n")
	b.WriteString("Une règle dont une source manque dans le snapshot est **non évaluée** et sort du score. Sources :\n\n")
	b.WriteString("| Source | Contenu | Collecte |\n|---|---|---|\n")
	b.WriteString("| `ldap` | comptes, groupes, ordinateurs, domaine | toujours |\n")
	b.WriteString("| `ldap_sd` | descripteurs de sécurité (ACL) | sauf `--no-acl` |\n")
	b.WriteString("| `ldap_schema` | schéma et droits étendus | toujours |\n")
	b.WriteString("| `ldap_adcs` | modèles, autorités, NTAuth | toujours |\n")
	b.WriteString("| `ldap_containers` | UO, conteneurs, GPO, AdminSDHolder | toujours |\n")
	b.WriteString("| `ldap_trusts` | relations d'approbation | toujours |\n")
	b.WriteString("| `ldap_msa` | lecteurs des mots de passe de gMSA et dMSA (msDS-GroupMSAMembership) | toujours (v1.6 et suivantes) |\n")
	b.WriteString("| `ldap_pso` | stratégies de mot de passe affinées (PSO) | toujours (lecture réservée par défaut aux Admins du domaine) |\n")
	b.WriteString("| `ldap_sacl` | SACL (audit des accès) des objets sensibles | `--collect-sacl`, compte avec SeSecurityPrivilege (v2.0-beta.4) |\n")
	b.WriteString("| `smb_sysvol` | ACL des dossiers de GPO dans SYSVOL | Windows, `--auth sspi` |\n")
	b.WriteString("| `smb_gpo_content` | contenu des GPO dans SYSVOL (préférences…) | Windows, `--auth sspi`, sauf `--no-gpo-content` |\n")
	b.WriteString("| `rpc_registry` | registre des autorités de certification | Windows, `--auth sspi`, sauf `--no-ca-registry` |\n")
	b.WriteString("| `rpc_dc_registry` | registre des contrôleurs de domaine (durcissement, mappage des certificats, filtres RPC) | Windows, `--auth sspi`, sauf `--no-dc-registry` |\n")
	b.WriteString("| `rpc_coercion` | liaison des interfaces RPC de coercition (MS-EFSR, MS-DFSNM) sur les DC | Windows, `--auth sspi`, avec `--rpc-coercion-probe` |\n")
	b.WriteString("| `ldap_forest` | domaines de la forêt et leurs DC (partition de configuration) | toujours (v1.7 et suivantes) |\n")
	b.WriteString("| `ldap_authn` | silos et stratégies d'authentification | toujours (v1.8 et suivantes) |\n")
	b.WriteString("| `ldap_sites` | sous-réseaux AD et adresses des DC (résolues par DNS) | toujours (v2.3 et suivantes) |\n")
	b.WriteString("| `ldap_backup` | date de la dernière sauvegarde de la partition du domaine | toujours (v2.3 et suivantes) |\n")
	b.WriteString("| `ldap_rodc` | réplication des mots de passe des RODC | toujours (v2.3 et suivantes) |\n")
	b.WriteString("| `ldap_dns` | zones DNS intégrées à l'AD | toujours (v2.3 et suivantes) |\n")
	b.WriteString("| `ldap_dmsa` | succession des dMSA (msDS-ManagedAccountPrecededByLink) | toujours (v2.4 et suivantes) |\n")
	b.WriteString("| `ldap_pwdmeta` | dates de réplication du mot de passe des comptes privilégiés (jamais le mot de passe) | toujours (v2.4 et suivantes) |\n")
	b.WriteString("| `ldap_cdp` | CRL publiées dans l'annuaire (CN=CDP) | toujours (v1.8 et suivantes) |\n")
	b.WriteString("| `http_ca` | inscription web AD CS (/certsrv/, CES) | sauf `--no-web-enrollment` |\n")
	b.WriteString("| `http_pki` | points HTTP de CDP, AIA et OCSP | sauf `--no-pki-http` (v1.8 et suivantes) |\n\n")

	b.WriteString("## Sommaire\n\n| Règle | Sévérité | Titre |\n|---|---|---|\n")
	cat := ""
	for _, r := range sorted {
		if r.Category != cat {
			cat = r.Category
			fmt.Fprintf(&b, "| **%s** | | |\n", categoryLabel(cat))
		}
		fmt.Fprintf(&b, "| [%s](#%s) | %s | %s |\n", r.ID, strings.ToLower(r.ID), severityLabel[r.Severity], mdCell(r.Title))
	}
	b.WriteByte('\n')

	cat = ""
	for _, r := range sorted {
		if r.Category != cat {
			cat = r.Category
			fmt.Fprintf(&b, "## %s\n\n", categoryLabel(cat))
		}
		fmt.Fprintf(&b, "### %s\n\n**%s**\n\n", r.ID, r.Title)
		if en, ok := r.I18n["en"]; ok && en.Title != "" {
			fmt.Fprintf(&b, "*%s*\n\n", en.Title)
		}
		b.WriteString("| | |\n|---|---|\n")
		fmt.Fprintf(&b, "| Sévérité | %s |\n", severityLabel[r.Severity])
		fmt.Fprintf(&b, "| Niveau ANSSI | %d |\n", r.ANSSILevel)
		fmt.Fprintf(&b, "| Poids | %d |\n", r.Weight)
		fmt.Fprintf(&b, "| Statut | %s (révision %d) |\n", r.Status, r.Revision)
		fmt.Fprintf(&b, "| Collection | `%s` |\n", r.Target.Collection)
		fmt.Fprintf(&b, "| Sources requises | %s |\n", codeList(r.Target.Requires))
		if refs := references(r); refs != "" {
			fmt.Fprintf(&b, "| Références | %s |\n", refs)
		}
		b.WriteByte('\n')
		fmt.Fprintf(&b, "%s\n\n", strings.TrimSpace(r.Description))
		if sc := strings.TrimSpace(r.Condition.Scope); sc != "" {
			fmt.Fprintf(&b, "Portée (objets examinés) :\n\n```\n%s\n```\n\n", sc)
		}
		fmt.Fprintf(&b, "Condition :\n\n```\n%s\n```\n\n", strings.TrimSpace(r.Condition.Where))
		fmt.Fprintf(&b, "**Correction** (effort %d) : %s\n\n", r.Remediation.Effort, strings.TrimSpace(r.Remediation.Summary))
		if ps := strings.TrimSpace(r.Remediation.PowerShell); ps != "" {
			fmt.Fprintf(&b, "<details><summary>Script PowerShell</summary>\n\n```powershell\n%s\n```\n\n</details>\n\n", ps)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func references(r *rules.Rule) string {
	var parts []string
	for _, a := range r.References.ANSSI {
		parts = append(parts, fmt.Sprintf("ANSSI `%s` (%s)", a.ID, a.Relation))
	}
	for _, c := range r.References.CIS {
		parts = append(parts, fmt.Sprintf("CIS %s %s", c.Benchmark, c.Control))
	}
	if len(r.References.MITRE) > 0 {
		parts = append(parts, "MITRE ATT&CK "+strings.Join(r.References.MITRE, ", "))
	}
	for _, l := range r.References.Links {
		parts = append(parts, "<"+l+">")
	}
	return mdCell(strings.Join(parts, " ; "))
}

func codeList(xs []string) string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = "`" + x + "`"
	}
	return strings.Join(out, ", ")
}

// mdCell neutralise les caractères qui casseraient une cellule de tableau.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.ReplaceAll(s, "\n", " ")
}
