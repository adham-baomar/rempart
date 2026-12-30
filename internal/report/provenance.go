// internal/report/provenance.go
//
// Traçabilité de la preuve (v2.2) : ce qu'il faut pour vérifier qu'un rapport
// vient bien du snapshot et des règles annoncés. Le rapport porte l'empreinte
// SHA-256 des fichiers lus et du catalogue, nomme les règles ajoutées ou
// remplacées par --rules-dir et rappelle les options qui changent le résultat.
// Ces empreintes ne prouvent rien contre qui réécrit le rapport lui-même :
// c'est le rôle d'une signature.
package report

import (
	"fmt"
	"strings"

	"github.com/adham-baomar/rempart/internal/rules"
)

// InputFile est un fichier de collecte lu par l'analyse.
type InputFile struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Encrypted bool   `json:"encrypted,omitempty"`
}

// RuleChange est une règle qui ne vient pas du catalogue intégré.
type RuleChange struct {
	ID     string `json:"id"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Catalogue décrit les règles évaluées.
type Catalogue struct {
	SHA256   string       `json:"sha256"`
	Rules    int          `json:"rules"`
	Added    []RuleChange `json:"added,omitempty"`
	Replaced []RuleChange `json:"replaced,omitempty"`
}

// Provenance est le bloc « provenance » d'un rapport.
type Provenance struct {
	Inputs           []InputFile `json:"inputs"`
	Catalogue        Catalogue   `json:"catalogue"`
	ExceptionsSHA256 string      `json:"exceptions_sha256,omitempty"`
	// ExceptionsSignedBy et ExceptionsKey : signataire vérifié des exceptions
	// (v2.4) ; absents si la signature n'a pas été vérifiée.
	ExceptionsSignedBy string   `json:"exceptions_signed_by,omitempty"`
	ExceptionsKey      string   `json:"exceptions_signer_key,omitempty"`
	EmergencyAccounts  []string `json:"emergency_accounts,omitempty"`
	Tier0OUs           []string `json:"tier0_ous,omitempty"`
	Tier1OUs           []string `json:"tier1_ous,omitempty"`
	Tier2OUs           []string `json:"tier2_ous,omitempty"`
	// PatchTable : table des correctifs remplaçant la table intégrée (v3.5).
	PatchTable *PatchSource `json:"patch_table,omitempty"`
}

// PatchSource identifie une table des correctifs signée.
type PatchSource struct {
	Date     string `json:"date"`
	SHA256   string `json:"sha256"`
	SignedBy string `json:"signed_by"`
	Key      string `json:"signer_key"`
}

// NewProvenance décrit les fichiers lus et le catalogue chargé.
func NewProvenance(inputs []InputFile, loaded []*rules.Rule) *Provenance {
	p := &Provenance{
		Inputs:    append([]InputFile{}, inputs...),
		Catalogue: Catalogue{SHA256: rules.Fingerprint(loaded), Rules: len(loaded)},
	}
	for _, r := range loaded {
		c := RuleChange{ID: r.ID, File: r.Source, SHA256: r.SHA256}
		switch {
		case r.Replaces:
			p.Catalogue.Replaced = append(p.Catalogue.Replaced, c)
		case r.External:
			p.Catalogue.Added = append(p.Catalogue.Added, c)
		}
	}
	return p
}

// ExceptionsSignature dit si les exceptions appliquées étaient signées ; vide
// sans exceptions.
func (p *Provenance) ExceptionsSignature() string {
	switch {
	case p == nil || p.ExceptionsSHA256 == "":
		return ""
	case p.ExceptionsSignedBy == "":
		return "exceptions non signées (signature non vérifiée : --exceptions-signers absent)"
	}
	return "exceptions signées par " + p.ExceptionsSignedBy + ", clé " + p.ExceptionsKey
}

// Warnings signale un catalogue différent du catalogue intégré.
func (p *Provenance) Warnings() []string {
	if p == nil {
		return nil
	}
	ids := func(cs []RuleChange) string {
		out := make([]string, len(cs))
		for i, c := range cs {
			out[i] = c.ID
		}
		return strings.Join(out, ", ")
	}
	var out []string
	if n := len(p.Catalogue.Replaced); n > 0 {
		out = append(out, fmt.Sprintf("Catalogue modifié : %d règle(s) intégrée(s) remplacée(s) par --rules-dir (%s).", n, ids(p.Catalogue.Replaced)))
	}
	if n := len(p.Catalogue.Added); n > 0 {
		out = append(out, fmt.Sprintf("Catalogue complété : %d règle(s) ajoutée(s) par --rules-dir (%s), prises en compte dans le score.", n, ids(p.Catalogue.Added)))
	}
	return out
}

// CompareProvenance signale ce qui rend deux audits peu comparables. Un rapport
// antérieur à la v2.2 n'a pas de provenance : rien n'est alors comparé.
func CompareProvenance(old, cur *Provenance) []string {
	if cur == nil {
		return nil
	}
	out := cur.Warnings()
	if old != nil && old.Catalogue.SHA256 != cur.Catalogue.SHA256 {
		out = append(out, "les deux audits n'ont pas le même catalogue de règles.")
	}
	return out
}

// Provenance renvoie celle du rapport de domaine ou de forêt (nil si absente).
func (a AnyReport) Provenance() *Provenance {
	switch {
	case a.Forest != nil:
		return a.Forest.Provenance
	case a.Domain != nil:
		return a.Domain.Provenance
	}
	return nil
}
