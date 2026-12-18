// internal/collector/sysvol/audit.go
//
// Stratégie d'audit avancée d'une GPO : Machine\Microsoft\Windows NT\Audit\
// audit.csv. Une ligne par sous-catégorie définie :
//
//	Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
//	,System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3
//
// La sous-catégorie est identifiée par son GUID (le nom dépend de la langue) ;
// « Setting Value » est un masque : 1 réussite, 2 échec, 0 aucun audit. Les
// lignes « Policy Target » autres que System (audit par utilisateur) sont
// ignorées.
package sysvol

import (
	"encoding/csv"
	"strconv"
	"strings"

	"github.com/adham75/rempart/internal/model"
)

func parseAuditCSV(text string) []model.AuditSetting {
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, _ := r.ReadAll() // les lignes lues avant une erreur de syntaxe sont conservées
	var out []model.AuditSetting
	for _, row := range rows {
		if len(row) < 7 || !strings.EqualFold(strings.TrimSpace(row[1]), "System") {
			continue
		}
		guid := strings.ToLower(strings.Trim(strings.TrimSpace(row[3]), "{}"))
		v, err := strconv.Atoi(strings.TrimSpace(row[6]))
		if len(guid) != 36 || err != nil || v < 0 || v > 3 {
			continue
		}
		out = append(out, model.AuditSetting{GUID: guid, Name: strings.TrimSpace(row[2]), Value: v})
	}
	return out
}
