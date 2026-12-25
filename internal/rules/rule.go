// internal/rules/rule.go
//
// Chargement des règles YAML : règles intégrées au binaire (rules/), complétées
// ou remplacées par celles d'un répertoire externe (--rules-dir). Chaque règle
// est validée contre schemas/rule.schema.json avant d'être compilée ; une règle
// invalide est refusée avec le chemin du fichier et la cause exacte.
//
// Une règle externe qui porte l'identifiant d'une règle intégrée la remplace :
// c'est le moyen d'ajuster un seuil sans recompiler.
package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	ruleset "github.com/adham-baomar/rempart/rules"
	"github.com/adham-baomar/rempart/schemas"
)

// Rule est une règle chargée. Les champs suivent le schéma JSON.
type Rule struct {
	ID            string `yaml:"id" json:"id"`
	SchemaVersion int    `yaml:"schema_version" json:"schema_version"`
	Revision      int    `yaml:"revision" json:"revision"`
	Status        string `yaml:"status" json:"status"`
	Title         string `yaml:"title" json:"title"`
	Description   string `yaml:"description" json:"description"`
	I18n          map[string]struct {
		Title              string `yaml:"title" json:"title,omitempty"`
		Description        string `yaml:"description" json:"description,omitempty"`
		RemediationSummary string `yaml:"remediation_summary" json:"remediation_summary,omitempty"`
	} `yaml:"i18n" json:"i18n,omitempty"`
	Category   string   `yaml:"category" json:"category"`
	Severity   string   `yaml:"severity" json:"severity"`
	ANSSILevel int      `yaml:"anssi_level" json:"anssi_level"`
	Weight     int      `yaml:"weight" json:"weight"`
	Saturation int      `yaml:"saturation" json:"saturation"`
	Tiering    string   `yaml:"tiering" json:"tiering"`
	Tags       []string `yaml:"tags" json:"tags,omitempty"`
	References struct {
		ANSSI []struct {
			ID       string `yaml:"id" json:"id"`
			Relation string `yaml:"relation" json:"relation"`
		} `yaml:"anssi" json:"anssi,omitempty"`
		CIS []struct {
			Benchmark string `yaml:"benchmark" json:"benchmark"`
			Control   string `yaml:"control" json:"control"`
		} `yaml:"cis" json:"cis,omitempty"`
		MITRE []string `yaml:"mitre" json:"mitre,omitempty"`
		Links []string `yaml:"links" json:"links,omitempty"`
	} `yaml:"references" json:"references"`
	Target struct {
		Collection string   `yaml:"collection" json:"collection"`
		Requires   []string `yaml:"requires" json:"requires"`
	} `yaml:"target" json:"target"`
	Condition struct {
		Engine string `yaml:"engine" json:"engine"`
		Where  string `yaml:"where" json:"where"`
		// Scope (facultatif) : objets de la collection concernés par la
		// règle ; seuls ceux-là sont évalués et comptés comme examinés.
		Scope string `yaml:"scope" json:"scope,omitempty"`
		// Unknown (facultatif) : objets dont la donnée nécessaire n'a pas été
		// lue. Ils ne sont pas évalués, et la règle n'est jamais « conforme »
		// tant qu'il en reste un.
		Unknown   string `yaml:"unknown" json:"unknown,omitempty"`
		Aggregate string `yaml:"aggregate" json:"aggregate,omitempty"`
	} `yaml:"condition" json:"condition"`
	Evidence struct {
		Fields  []string `yaml:"fields" json:"fields"`
		Message string   `yaml:"message" json:"message"`
	} `yaml:"evidence" json:"evidence"`
	Remediation struct {
		Summary    string   `yaml:"summary" json:"summary"`
		Effort     int      `yaml:"effort" json:"effort"`
		PowerShell string   `yaml:"powershell" json:"powershell"`
		References []string `yaml:"references" json:"references,omitempty"`
	} `yaml:"remediation" json:"remediation"`

	// Source est le chemin d'origine (« builtin:ad/kerberos/RMP-KRB-001.yaml »
	// ou chemin du fichier externe).
	Source string `yaml:"-" json:"source"`
	// SHA256 est l'empreinte du fichier de la règle, fins de ligne ramenées à LF.
	SHA256 string `yaml:"-" json:"-"`
	// External : règle lue dans --rules-dir. Replaces : elle remplace une règle
	// intégrée par un contenu différent.
	External bool `yaml:"-" json:"-"`
	Replaces bool `yaml:"-" json:"-"`
}

// LoadError regroupe les règles refusées.
type LoadError struct {
	Problems []string
}

func (e *LoadError) Error() string {
	return fmt.Sprintf("%d règle(s) invalide(s) :\n  %s", len(e.Problems), strings.Join(e.Problems, "\n  "))
}

// validator compile le schéma des règles une seule fois.
func validator() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.RuleSchema))
	if err != nil {
		return nil, fmt.Errorf("schéma des règles illisible : %w", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(schemas.RuleSchemaURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(schemas.RuleSchemaURL)
}

// Load charge les règles intégrées puis celles de extra (nil : aucune). Les
// fichiers .yaml et .yml sont lus récursivement. L'ordre du résultat est celui
// des identifiants.
func Load(extra fs.FS) ([]*Rule, error) {
	sch, err := validator()
	if err != nil {
		return nil, err
	}
	byID := map[string]*Rule{}
	var problems []string
	load := func(fsys fs.FS, prefix string, external bool) {
		files, err := yamlFiles(fsys)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s : %v", prefix, err))
			return
		}
		seen := map[string]string{}
		for _, f := range files {
			src := prefix + f
			data, err := fs.ReadFile(fsys, f)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s : %v", src, err))
				continue
			}
			r, err := parseRule(data, sch)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s : %v", src, err))
				continue
			}
			if other, dup := seen[r.ID]; dup {
				problems = append(problems, fmt.Sprintf("%s : identifiant %s déjà défini dans %s", src, r.ID, other))
				continue
			}
			seen[r.ID] = src
			r.Source = src
			r.SHA256 = Digest(data)
			r.External = external
			if prev := byID[r.ID]; external && prev != nil {
				if prev.SHA256 == r.SHA256 {
					continue // copie à l'identique : la règle intégrée reste
				}
				r.Replaces = true
			}
			byID[r.ID] = r // une règle externe remplace la règle intégrée
		}
	}
	load(ruleset.FS, "builtin:", false)
	if extra != nil {
		load(extra, "", true)
	}
	if len(problems) > 0 {
		return nil, &LoadError{Problems: problems}
	}
	out := make([]*Rule, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Digest est l'empreinte SHA-256 d'un fichier texte, fins de ligne ramenées à
// LF (une règle copiée sous Windows garde la même empreinte).
func Digest(data []byte) string {
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	return hex.EncodeToString(sum[:])
}

// Fingerprint est l'empreinte d'un catalogue chargé : SHA-256 des lignes
// « identifiant empreinte », triées par identifiant.
func Fingerprint(loaded []*Rule) string {
	lines := make([]string, len(loaded))
	for i, r := range loaded {
		lines[i] = r.ID + " " + r.SHA256 + "\n"
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:])
}

func yamlFiles(fsys fs.FS) ([]string, error) {
	var files []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(path.Ext(p))
		if !d.IsDir() && (ext == ".yaml" || ext == ".yml") {
			files = append(files, p)
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

// parseRule décode un fichier, le valide contre le schéma puis le décode dans Rule.
func parseRule(data []byte, sch *jsonschema.Schema) (*Rule, error) {
	var generic any
	if err := yaml.Unmarshal(data, &generic); err != nil {
		return nil, fmt.Errorf("YAML invalide : %w", err)
	}
	// Passage par JSON : le validateur attend des valeurs JSON (nombres, chaînes,
	// tableaux, objets à clés textuelles).
	js, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("YAML non convertible en JSON (clé non textuelle ?) : %w", err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(js))
	if err != nil {
		return nil, err
	}
	if err := sch.Validate(doc); err != nil {
		var ve *jsonschema.ValidationError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("non conforme au schéma : %s", flattenValidation(ve))
		}
		return nil, err
	}
	r := &Rule{Saturation: 10, Tiering: "any"}
	if err := yaml.Unmarshal(data, r); err != nil {
		return nil, fmt.Errorf("YAML invalide : %w", err)
	}
	return r, nil
}

// flattenValidation rend les causes feuilles d'une erreur de validation sur une
// ligne chacune, avec leur emplacement dans la règle.
func flattenValidation(ve *jsonschema.ValidationError) string {
	printer := message.NewPrinter(language.English)
	var leaves []string
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			loc := "/" + strings.Join(e.InstanceLocation, "/")
			leaves = append(leaves, fmt.Sprintf("%s : %s", loc, e.ErrorKind.LocalizedString(printer)))
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	return strings.Join(leaves, " ; ")
}
