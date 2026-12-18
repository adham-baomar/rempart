// internal/report/csv.go
//
// Export CSV des défauts : une ligne par objet en défaut, pour le suivi des
// corrections dans un tableur (Excel, LibreOffice) ou un outil de ticketing.
//
// Choix de format :
//   - UTF-8 avec BOM : Excel l'exige pour afficher les accents correctement ;
//     PowerShell (Import-Csv) et pandas (encoding="utf-8-sig") l'acceptent.
//   - Séparateur « ; » par défaut : c'est celui qu'attend Excel avec les
//     paramètres régionaux français. « , » et la tabulation sont disponibles.
//   - Fins de ligne CRLF (RFC 4180) ; champs entre guillemets si nécessaire.
//   - Protection contre l'injection de formules (CSV injection, OWASP) : les
//     noms d'objets et les messages viennent de l'annuaire et peuvent être
//     choisis par un attaquant (nom d'ordinateur, description…). Toute cellule
//     de texte commençant par = + - @, une tabulation ou un retour chariot est
//     préfixée d'une apostrophe, que le tableur n'affiche pas.
//
// La colonne « empreinte » reprend l'empreinte SARIF (règle + domaine + objet) :
// elle identifie un même constat d'un audit à l'autre, ce qui permet de
// fusionner deux exports ou de suivre un ticket.
package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// CSVHeader est l'en-tête de l'export, dans l'ordre des colonnes. Il fait
// partie du contrat : une colonne ne peut être qu'ajoutée en fin de ligne.
var CSVHeader = []string{
	"domaine", "date_collecte", "regle", "revision", "titre", "categorie", "severite",
	"niveau_anssi", "objet", "dn", "tier0", "message", "penalite_regle", "effort",
	"correction", "anssi", "mitre", "empreinte",
	"accepte", "exception", "approuve_par", "echeance",
}

// CSVOptions règle le format de l'export.
type CSVOptions struct {
	Delimiter rune // ';' (défaut si nul), ',' ou '\t'
	NoBOM     bool // ne pas écrire l'indicateur d'ordre des octets UTF-8
}

// ParseCSVDelimiter convertit la valeur de --csv-delimiter.
func ParseCSVDelimiter(s string) (rune, error) {
	switch strings.ToLower(s) {
	case ";", "semicolon", "point-virgule":
		return ';', nil
	case ",", "comma", "virgule":
		return ',', nil
	case "tab", "\t", "tabulation":
		return '\t', nil
	}
	return 0, fmt.Errorf("séparateur CSV %q : ;, , ou tab attendu", s)
}

// WriteCSV écrit les défauts du rapport, un objet par ligne, dans l'ordre des
// constats (sévérité décroissante si l'appelant les a triés) puis des objets.
// Les règles conformes, non évaluées ou en erreur ne produisent pas de ligne :
// elles figurent dans les rapports JSON, HTML et SARIF.
func (r *Report) WriteCSV(w io.Writer, opt CSVOptions) error {
	cw, err := newCSVWriter(w, opt)
	if err != nil {
		return err
	}
	if err := r.writeCSVRows(cw); err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}

// newCSVWriter écrit le BOM éventuel et l'en-tête.
func newCSVWriter(w io.Writer, opt CSVOptions) (*csv.Writer, error) {
	return newCSVWriterHeader(w, opt, CSVHeader)
}

// newCSVWriterHeader est newCSVWriter avec un en-tête au choix.
func newCSVWriterHeader(w io.Writer, opt CSVOptions, header []string) (*csv.Writer, error) {
	delim := opt.Delimiter
	if delim == 0 {
		delim = ';'
	}
	if delim != ';' && delim != ',' && delim != '\t' {
		return nil, fmt.Errorf("séparateur CSV %q non pris en charge", delim)
	}
	if !opt.NoBOM {
		if _, err := io.WriteString(w, "\uFEFF"); err != nil {
			return nil, err
		}
	}
	cw := csv.NewWriter(w)
	cw.Comma = delim
	cw.UseCRLF = true
	if err := cw.Write(header); err != nil {
		return nil, err
	}
	return cw, nil
}

// writeCSVRows écrit une ligne par objet en défaut.
func (r *Report) writeCSVRows(cw *csv.Writer) error {
	collected := ""
	if !r.Collection.StartedAt.IsZero() {
		collected = r.Collection.StartedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	for _, f := range r.Findings {
		if f.Status != "fail" {
			continue
		}
		correction := oneLine(f.Remediation.Summary)
		anssi := strings.Join(f.References.ANSSI, " ")
		mitre := strings.Join(f.References.MITRE, " ")
		penalty := strconv.FormatFloat(f.Penalty, 'f', 2, 64)
		for _, m := range f.Matches {
			row := []string{
				safeCell(r.Domain.DNSName),
				collected,
				f.RuleID,
				strconv.Itoa(f.Revision),
				safeCell(f.Title),
				f.Category,
				f.Severity,
				strconv.Itoa(f.ANSSILevel),
				safeCell(oneLine(m.Object)),
				safeCell(oneLine(dnOf(m.Fields))),
				yesNo(m.Tier0),
				safeCell(oneLine(m.Message)),
				penalty,
				strconv.Itoa(f.Remediation.Effort),
				safeCell(correction),
				safeCell(anssi),
				safeCell(mitre),
				fingerprint(r.Domain.DNSName, f.RuleID, m.Object),
			}
			if a := f.AcceptanceOf(m.Object); a != nil {
				row = append(row, "oui", safeCell(a.ID), safeCell(oneLine(a.ApprovedBy)), a.Expires)
			} else {
				row = append(row, "non", "", "", "")
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteCSVFile écrit l'export CSV de façon atomique, avec les droits 0600 :
// il liste les faiblesses du domaine objet par objet.
func (r *Report) WriteCSVFile(path string, opt CSVOptions) error {
	return writeAtomic(path, ".rempart-report-*.csv", func(w io.Writer) error { return r.WriteCSV(w, opt) })
}

// oneLine replie les espaces, tabulations et sauts de ligne : une cellule sur
// plusieurs lignes est mal lue par de nombreux outils (grep, SIEM, ticketing).
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// safeCell neutralise une cellule qu'un tableur interpréterait comme une
// formule. La liste suit la recommandation OWASP « CSV Injection ».
func safeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "oui"
	}
	return "non"
}
