// internal/cli/inspect.go
//
// Commande « rempart inspect <snapshot.json> » : relit un snapshot, l'enrichit
// et affiche ce que verront les règles (principaux privilégiés, groupes ouverts
// à tous, modèles de certificats et autorités). Elle sert à vérifier
// l'enrichissement sur un vrai domaine avant le moteur de règles (Phase 5), et
// restera utile au débogage. Elle ne fait aucun accès réseau.
package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adham75/rempart/internal/enrich"
	"github.com/adham75/rempart/internal/model"
)

func newInspectCommand(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <snapshot.json>",
		Short: "Affiche les données enrichies d'un snapshot (sans connexion au domaine)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			f, err := os.Open(args[0])
			if err != nil {
				return newUsageError("snapshot illisible : %v", err)
			}
			defer f.Close()
			snap, err := model.ReadSnapshot(f)
			if err != nil {
				return err
			}
			r := enrich.Build(snap, snap.Meta.StartedAt)
			printInspect(cmd.OutOrStdout(), snap, r)
			return nil
		},
	}
}

func printInspect(w io.Writer, snap *model.Snapshot, r *enrich.Result) {
	fmt.Fprintf(w, "Domaine %s, collecté le %s (sources : %s)\n\n", snap.Domain.DNSName,
		snap.Meta.StartedAt.Format("2006-01-02 15:04"), strings.Join(snap.Meta.Sources, ", "))

	var priv, open []string
	for _, p := range r.Directory.Principals() {
		if p.Kind != enrich.KindUser && p.Kind != enrich.KindComputer && p.Kind != enrich.KindGroup {
			if p.LowPrivileged && p.Kind == enrich.KindWellKnown {
				open = append(open, p.Name)
			}
			continue
		}
		if p.Privileged && p.Kind != enrich.KindGroup && p.Enabled {
			priv = append(priv, p.Name)
		}
		if p.LowPrivileged {
			open = append(open, p.Name)
		}
	}
	fmt.Fprintf(w, "Comptes privilégiés actifs (%d) : %s\n", len(priv), strings.Join(priv, ", "))
	fmt.Fprintf(w, "Principaux ouverts à tous (%d) : %s\n", len(open), strings.Join(open, ", "))

	if snap.ADCS == nil {
		fmt.Fprintln(w, "\nAD CS : non collecté")
	} else if !snap.ADCS.Installed {
		fmt.Fprintln(w, "\nAD CS : non installé")
	}
	if len(r.Authorities) > 0 {
		fmt.Fprintln(w, "\nAutorités d'entreprise :")
		for _, a := range r.Authorities {
			fmt.Fprintf(w, "  %-24s %s, %d modèles publiés, NTAuth %s, expire le %s%s\n", a.Name, a.DNSHostName,
				len(a.Templates), yesNo(a.InNTAuth), a.CertificateExpires.Format("2006-01-02"),
				listSuffix(" ; modifiable par ", a.LowPrivWriters))
		}
	}
	if len(r.Templates) > 0 {
		fmt.Fprintln(w, "\nModèles publiés (ESC1* : sujet fourni, authentification, sans approbation, inscription ouverte) :")
		unpublished := 0
		for _, t := range r.Templates {
			if !t.Published {
				unpublished++
				continue
			}
			marks := []string{}
			if t.EnrolleeSuppliesSubject {
				marks = append(marks, "sujet fourni")
			}
			if t.AllowsAuthentication {
				marks = append(marks, "authentification")
			}
			if t.EnrollmentAgent {
				marks = append(marks, "agent d'inscription")
			}
			if t.ManagerApproval {
				marks = append(marks, "approbation")
			}
			if t.NoSecurityExtension {
				marks = append(marks, "sans extension SID")
			}
			flag := "    "
			if t.EnrolleeSuppliesSubject && t.AllowsAuthentication && !t.ManagerApproval &&
				t.RASignature == 0 && len(t.LowPrivEnrollers) > 0 {
				flag = "ESC1"
			}
			acl := ""
			if !t.ACLRead {
				acl = " ; ACL non lue"
			}
			fmt.Fprintf(w, "  %s %-28s [%s]%s%s%s\n", flag, t.Name, strings.Join(marks, ", "),
				listSuffix(" ; inscription : ", t.LowPrivEnrollers), listSuffix(" ; modifiable par : ", t.LowPrivWriters), acl)
		}
		fmt.Fprintf(w, "  (%d modèles non publiés ignorés)\n", unpublished)
		fmt.Fprintln(w, "  * détection provisoire : la décision finale reviendra au moteur de règles (Phase 5)")
	}
	for _, msg := range r.Warnings {
		fmt.Fprintf(w, "avertissement : %s\n", msg)
	}
}

func yesNo(b bool) string {
	if b {
		return "oui"
	}
	return "non"
}

func listSuffix(prefix string, items []string) string {
	if len(items) == 0 {
		return ""
	}
	return prefix + strings.Join(items, ", ")
}
