// internal/report/matrix.go
//
// Export CSV de la matrice de conformité : exigence → règle → preuve → statut.
// Une ligne par objet en défaut ; une règle sans défaut (conforme, non évaluée)
// ou une exigence sans règle chargée produit une seule ligne, objet vide.
// Mêmes choix de format que l'export des défauts (csv.go) : BOM UTF-8, « ; »,
// CRLF, protection contre l'injection de formules.
package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"

	"github.com/adham-baomar/rempart/internal/exceptions"
)

// MatrixCSVHeader est l'en-tête de l'export de la matrice. Comme CSVHeader,
// une colonne ne peut qu'être ajoutée en fin de ligne.
var MatrixCSVHeader = []string{
	"domaine", "date_collecte", "referentiel", "exigence", "controle", "controle_confirme",
	"titre_exigence", "niveau", "statut_exigence", "couverture", "partielle", "regle", "relation",
	"statut_regle", "objet", "valeur_lue", "source_collecte", "message", "profil",
	"accepte", "exception", "approuve_par", "echeance",
}

var ruleStatusFR = map[string]string{
	"pass": "conforme", "fail": "en défaut", "not_evaluated": "non évaluée", "error": "erreur",
}

// matrixRows compte les lignes de l'export.
func (r *Report) matrixRows() int {
	if r.Compliance == nil {
		return 0
	}
	n := 0
	for _, q := range r.Compliance.Requirements {
		if len(q.Rules) == 0 {
			n++
		}
		for _, rr := range q.Rules {
			if len(rr.Evidence) == 0 {
				n++
			} else {
				n += len(rr.Evidence)
			}
		}
	}
	return n
}

func (r *Report) writeMatrixRows(cw *csv.Writer) error {
	if r.Compliance == nil {
		return nil
	}
	collected := ""
	if !r.Collection.StartedAt.IsZero() {
		collected = r.Collection.StartedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	for _, q := range r.Compliance.Requirements {
		level := ""
		if q.Level > 0 {
			level = strconv.Itoa(q.Level)
		}
		base := []string{
			safeCell(r.Domain.DNSName), collected, q.Framework, safeCell(q.ID), safeCell(q.Control), yesNo(q.Confirmed),
			safeCell(q.Title), level, q.Label(), q.Coverage, yesNo(q.Partial),
		}
		row := func(rule, rel, rstatus, obj, val, src, msg string, ex *exceptions.Ref) error {
			out := append(append([]string{}, base...), rule, rel, rstatus, obj, val, src, msg, safeCell(q.Profile))
			if ex != nil {
				out = append(out, "oui", safeCell(ex.ID), safeCell(oneLine(ex.ApprovedBy)), ex.Expires)
			} else {
				out = append(out, "non", "", "", "")
			}
			return cw.Write(out)
		}
		if len(q.Rules) == 0 {
			if err := row("", "", "", "", "", "", "aucune règle chargée pour cette exigence", nil); err != nil {
				return err
			}
		}
		for _, rr := range q.Rules {
			src := safeCell(joinSpace(rr.Sources))
			st := ruleStatusFR[rr.Status]
			if len(rr.Evidence) == 0 {
				msg := rr.Reason
				if rr.Status == "pass" {
					msg = fmt.Sprintf("%d objet(s) examiné(s), aucun en défaut", rr.Checked)
				}
				if err := row(rr.ID, rr.Relation, st, "", "", src, safeCell(oneLine(msg)), nil); err != nil {
					return err
				}
				continue
			}
			for _, e := range rr.Evidence {
				// Un défaut accepté reste listé, avec le statut « accepté ».
				est := st
				if e.Exception != nil {
					est = "accepté"
				}
				if err := row(rr.ID, rr.Relation, est, safeCell(oneLine(e.Object)), safeCell(oneLine(e.Value)), src, safeCell(oneLine(e.Message)), e.Exception); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func joinSpace(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += " "
		}
		out += x
	}
	return out
}

// WriteMatrixCSV écrit la matrice de conformité du domaine.
func (r *Report) WriteMatrixCSV(w io.Writer, opt CSVOptions) error {
	cw, err := newCSVWriterHeader(w, opt, MatrixCSVHeader)
	if err != nil {
		return err
	}
	if err := r.writeMatrixRows(cw); err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}

// WriteMatrixCSVFile écrit la matrice de façon atomique (droits 0600).
func (r *Report) WriteMatrixCSVFile(path string, opt CSVOptions) error {
	return writeAtomic(path, ".rempart-matrix-*.csv", func(w io.Writer) error { return r.WriteMatrixCSV(w, opt) })
}

// WriteMatrixCSV écrit la matrice de tous les domaines collectés (colonne domaine).
func (fr *ForestReport) WriteMatrixCSV(w io.Writer, opt CSVOptions) error {
	cw, err := newCSVWriterHeader(w, opt, MatrixCSVHeader)
	if err != nil {
		return err
	}
	for _, r := range fr.Domains {
		if err := r.writeMatrixRows(cw); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteMatrixCSVFile écrit la matrice de forêt de façon atomique (droits 0600).
func (fr *ForestReport) WriteMatrixCSVFile(path string, opt CSVOptions) error {
	return writeAtomic(path, ".rempart-matrix-*.csv", func(w io.Writer) error { return fr.WriteMatrixCSV(w, opt) })
}

// MatrixRows compte les lignes de la matrice d'un domaine ou de la forêt.
func MatrixRows(r *Report, fr *ForestReport) int {
	if fr != nil {
		n := 0
		for _, d := range fr.Domains {
			n += d.matrixRows()
		}
		return n
	}
	return r.matrixRows()
}
