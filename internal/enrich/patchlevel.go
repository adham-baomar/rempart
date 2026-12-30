// internal/enrich/patchlevel.go
//
// Niveau de correctifs des contrôleurs de domaine (v3.5) : la version lue dans
// le registre (build et UBR) est comparée à une table hors ligne « CVE →
// révision minimale par build ». La table intégrée (patchtable.json) reprend
// les fiches CVE publiées par Microsoft ; elle est datée, ne couvre que les CVE
// qu'elle liste, et peut être remplacée par un fichier signé (--patch-table).
// Une version non lue ou un build hors de la table donne « inconnu », jamais
// « à jour ». Les correctifs à chaud (hotpatch) ont des révisions propres qui
// ne sont pas décrites ici.
package enrich

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// États du niveau de correctifs d'un DC.
const (
	PatchCurrent  = "current"
	PatchOutdated = "outdated"
	PatchUnknown  = "unknown"
)

// PatchTable est la table « CVE → révision minimale par build ».
type PatchTable struct {
	Format int    `json:"format"`
	Date   string `json:"date"`
	// Builds : builds de Windows Server couverts par la table.
	Builds  []int        `json:"builds"`
	Entries []PatchEntry `json:"entries"`
}

// PatchEntry décrit une CVE. Fixed : build → première révision (UBR)
// corrigée ; un build couvert mais absent n'est pas concerné.
type PatchEntry struct {
	CVE       string      `json:"cve"`
	Title     string      `json:"title"`
	Published string      `json:"published"` // AAAA-MM-JJ
	Source    string      `json:"source"`
	Fixed     map[int]int `json:"fixed"`
}

//go:embed patchtable.json
var builtinPatchJSON []byte

var builtinPatchTable = func() *PatchTable {
	t, err := ParsePatchTable(builtinPatchJSON)
	if err != nil {
		panic("table des correctifs intégrée : " + err.Error())
	}
	return t
}()

// BuiltinPatchTable renvoie la table intégrée au binaire.
func BuiltinPatchTable() *PatchTable { return builtinPatchTable }

// ParsePatchTable lit et contrôle une table. Un champ inconnu est refusé :
// une faute de frappe ne doit pas désactiver un contrôle en silence.
func ParsePatchTable(data []byte) (*PatchTable, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var t PatchTable
	if err := dec.Decode(&t); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("contenu après la table")
	}
	if t.Format != 1 {
		return nil, fmt.Errorf("format %d inconnu (1 attendu)", t.Format)
	}
	if _, err := time.Parse(time.DateOnly, t.Date); err != nil {
		return nil, fmt.Errorf("date %q : AAAA-MM-JJ attendu", t.Date)
	}
	if len(t.Builds) == 0 || len(t.Entries) == 0 {
		return nil, errors.New("aucun build ou aucune CVE")
	}
	seen := map[string]bool{}
	for _, e := range t.Entries {
		if e.CVE == "" || seen[e.CVE] {
			return nil, fmt.Errorf("CVE %q vide ou répétée", e.CVE)
		}
		seen[e.CVE] = true
		if _, err := time.Parse(time.DateOnly, e.Published); err != nil {
			return nil, fmt.Errorf("%s : date de publication %q : AAAA-MM-JJ attendu", e.CVE, e.Published)
		}
		if len(e.Fixed) == 0 {
			return nil, fmt.Errorf("%s : aucune révision corrigée", e.CVE)
		}
		for b, ubr := range e.Fixed {
			if !slices.Contains(t.Builds, b) || ubr <= 0 {
				return nil, fmt.Errorf("%s : build %d hors de la table ou révision nulle", e.CVE, b)
			}
		}
	}
	return &t, nil
}

// patchLevel compare build.ubr aux CVE publiées à la date de la collecte
// (ubr vaut -1 s'il est inconnu). required est la révision qui les corrige
// toutes.
func (t *PatchTable) patchLevel(build, ubr int, collected time.Time) (status string, missing []string, required int, reason string) {
	switch {
	case build <= 0 || ubr < 0:
		return PatchUnknown, []string{}, 0, "build ou révision (UBR) non lus"
	case !slices.Contains(t.Builds, build):
		return PatchUnknown, []string{}, 0, "build " + strconv.Itoa(build) + " absent de la table des correctifs"
	}
	day := collected.UTC().Format(time.DateOnly)
	missing = []string{}
	for _, e := range t.Entries {
		if fixed, ok := e.Fixed[build]; ok && e.Published <= day && ubr < fixed {
			missing = append(missing, e.CVE)
			required = max(required, fixed)
		}
	}
	if len(missing) > 0 {
		return PatchOutdated, missing, required, fmt.Sprintf("%d CVE de la table non corrigées : %s", len(missing), strings.Join(missing, ", "))
	}
	return PatchCurrent, missing, 0, "à jour pour les CVE de la table du " + t.Date
}

// applyPatchLevel renseigne les champs de correctifs de h (applyCertMapping
// doit déjà avoir rempli WindowsBuild).
func applyPatchLevel(h *DCHardening, ubr *uint32, table *PatchTable, collected time.Time) {
	if table == nil {
		table = builtinPatchTable
	}
	rev := -1
	if h.RegistryRead && ubr != nil {
		rev = int(*ubr)
	}
	build := 0
	if h.RegistryRead {
		build = h.WindowsBuild
	}
	var required int
	h.PatchStatus, h.MissingCVEs, required, h.PatchReason = table.patchLevel(build, rev, collected)
	h.PatchRequired = ""
	if required > 0 {
		h.PatchRequired = fmt.Sprintf("%d.%d", build, required)
	}
	h.PatchTableDate = table.Date
}
