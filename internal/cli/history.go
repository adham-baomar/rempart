// internal/cli/history.go
//
// --history : relit des rapports JSON précédents pour la courbe d'évolution.
package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/adham-baomar/rempart/internal/report"
)

// loadHistory lit les rapports désignés par --history : des fichiers, ou des
// répertoires dont on lit les *.json. Dans un répertoire, ce qui n'est pas un
// rapport (un snapshot, par exemple) est ignoré avec un avertissement ; un
// fichier nommé sur la ligne de commande doit être lisible.
func loadHistory(paths []string, warn io.Writer) ([]historyFile, error) {
	var out []historyFile
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, newUsageError("--history : %v", err)
		}
		if !st.IsDir() {
			r, err := readReportFile(p)
			if err != nil {
				return nil, newUsageError("--history : %v", err)
			}
			out = append(out, historyFile{path: p, report: r, named: true})
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			return nil, newUsageError("--history : %v", err)
		}
		skipped := 0
		for _, e := range entries {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
				continue
			}
			file := filepath.Join(p, e.Name())
			r, err := readReportFile(file)
			// Un JSON quelconque se décode en rapport vide : la date de collecte
			// et le domaine distinguent un vrai rapport.
			if err != nil || !isReport(r) {
				skipped++
				continue
			}
			out = append(out, historyFile{path: file, report: r})
		}
		if skipped > 0 {
			fmt.Fprintf(warn, "rempart : --history %s : %d fichier(s) JSON ignoré(s) (pas un rapport « analyze -o »)\n", p, skipped)
		}
	}
	return out, nil
}

type historyFile struct {
	path   string
	report report.AnyReport
	named  bool
}

func isReport(a report.AnyReport) bool {
	if a.Forest != nil {
		return len(a.Forest.Domains) > 0
	}
	return a.Domain.Domain.DNSName != "" && !a.Domain.Collection.StartedAt.IsZero()
}

// attachHistory ajoute à rep les audits précédents de son domaine.
func attachHistory(rep *report.Report, files []historyFile, warn io.Writer) error {
	for _, f := range files {
		old := f.report.Domain
		if f.report.Forest != nil {
			for _, d := range f.report.Forest.Domains {
				if report.SameDomain(d, rep) {
					old = d
					break
				}
			}
		}
		if old == nil || !report.SameDomain(old, rep) {
			if f.named {
				return newUsageError("--history : %s ne porte pas sur le domaine %s", f.path, rep.Domain.DNSName)
			}
			fmt.Fprintf(warn, "rempart : --history : %s ignoré (autre domaine)\n", f.path)
			continue
		}
		rep.AddHistory(old)
	}
	return nil
}
