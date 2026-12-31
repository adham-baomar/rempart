// internal/ui/editor.go
//
// Écrans « Règles » et « Exceptions » : consulter le catalogue, écrire une règle
// YAML ou des exceptions, les essayer sur un snapshot et les enregistrer. La
// validation est celle de la ligne de commande (internal/rules,
// internal/exceptions). La signature reste en ligne de commande.
package ui

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing/fstest"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/exceptions"
	"github.com/adham-baomar/rempart/internal/fsutil"
	"github.com/adham-baomar/rempart/internal/rules"
	ruleset "github.com/adham-baomar/rempart/rules"
)

const (
	maxEditorBody = 256 << 10
	// ownRules : dossier des règles créées ici quand « ui » est lancé sans
	// --rules-dir.
	ownRules = "regles"
	draft    = "brouillon.yaml"
)

// rulesFolder est le dossier où l'interface lit et écrit les règles.
func (s *Server) rulesFolder() string {
	if s.opts.RulesDir != "" {
		return s.opts.RulesDir
	}
	return filepath.Join(s.opts.Dir, ownRules)
}

// editorRules charge le catalogue vu par l'éditeur : règles intégrées et règles
// du dossier, s'il existe.
func (s *Server) editorRules() ([]*rules.Rule, error) {
	var extra fs.FS
	switch st, err := os.Stat(s.rulesFolder()); {
	case err == nil && st.IsDir():
		extra = os.DirFS(s.rulesFolder())
	case err == nil || !errors.Is(err, fs.ErrNotExist):
		return nil, svc.Invalid("dossier des règles inutilisable : %s", s.rulesFolder())
	}
	loaded, err := rules.Load(extra)
	if err != nil {
		return nil, &svc.InputError{Err: err}
	}
	return loaded, nil
}

type ruleLine struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	External bool   `json:"external"`
	Replaces bool   `json:"replaces"`
}

type ruleList struct {
	Dir     string     `json:"dir"`
	Applied bool       `json:"applied"` // le dossier sert aux analyses (--rules-dir)
	Rules   []ruleLine `json:"rules"`
}

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	loaded, err := s.editorRules()
	if err != nil {
		fail(w, err)
		return
	}
	out := ruleList{Dir: s.rulesFolder(), Applied: s.opts.RulesDir != "", Rules: []ruleLine{}}
	for _, r := range loaded {
		out.Rules = append(out.Rules, ruleLine{r.ID, r.Title, r.Category, r.Severity, r.External, r.Replaces})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleRuleSource rend le texte YAML d'une règle du catalogue. L'identifiant
// ne sert qu'à la retrouver : aucun chemin ne vient du navigateur.
func (s *Server) handleRuleSource(w http.ResponseWriter, r *http.Request) {
	loaded, err := s.editorRules()
	if err != nil {
		fail(w, err)
		return
	}
	id := r.URL.Query().Get("id")
	for _, rule := range loaded {
		if rule.ID != id {
			continue
		}
		var data []byte
		if rule.External {
			data, err = fs.ReadFile(os.DirFS(s.rulesFolder()), rule.Source)
		} else {
			data, err = fs.ReadFile(ruleset.FS, strings.TrimPrefix(rule.Source, "builtin:"))
		}
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"yaml": string(data), "external": rule.External})
		return
	}
	fail(w, svc.Invalid("règle inconnue : %q", id))
}

// parseDraft valide une règle saisie (schéma et expressions). builtin dit si
// elle porte l'identifiant d'une règle intégrée.
func parseDraft(text string) (*rules.Rule, *rules.Engine, bool, error) {
	// Une zone de texte sous Windows peut renvoyer des fins de ligne CRLF.
	data := []byte(strings.ReplaceAll(text, "\r\n", "\n"))
	builtins, err := rules.Load(nil)
	if err != nil {
		return nil, nil, false, err
	}
	loaded, err := rules.Load(fstest.MapFS{draft: &fstest.MapFile{Data: data}})
	if err != nil {
		return nil, nil, false, &svc.InputError{Err: err}
	}
	var rule *rules.Rule
	known := map[string]string{}
	for _, b := range builtins {
		known[b.ID] = b.SHA256
	}
	for _, r := range loaded {
		if r.External {
			rule = r
		}
	}
	if rule == nil {
		// Copie à l'identique d'une règle intégrée, ou texte vide.
		for _, r := range builtins {
			if r.SHA256 == rules.Digest(data) {
				return nil, nil, false, svc.Invalid("ce texte est identique à la règle intégrée %s : rien à essayer", r.ID)
			}
		}
		return nil, nil, false, svc.Invalid("aucune règle dans ce texte")
	}
	engine, err := rules.NewEngine([]*rules.Rule{rule})
	if err != nil {
		return nil, nil, false, &svc.InputError{Err: err}
	}
	_, builtin := known[rule.ID]
	return rule, engine, builtin, nil
}

// trial est la demande d'essai commune aux deux éditeurs.
type trial struct {
	File      string `json:"file"`
	Domain    string `json:"domain"`
	Emergency string `json:"emergency"`
}

// analyzeOne analyse un seul domaine du snapshot avec la session préparée par
// tune.
func (s *Server) analyzeOne(t trial, tune func(*svc.Session) error) (*svc.Analysis, error) {
	path, err := s.path(t.File)
	if err != nil {
		return nil, err
	}
	opener := s.opener()
	in, err := opener.Open(path)
	if err != nil {
		return nil, asInput(err)
	}
	ses, err := svc.Prepare(s.config(t.Emergency), opener.Read)
	if err != nil {
		return nil, err
	}
	if err := tune(ses); err != nil {
		return nil, err
	}
	domain := t.Domain
	if domain == "" && in.Forest != nil {
		domain = in.Forest.Forest.RootDomain
	}
	out, err := svc.Run(in, domain, ses, s.opts.Version)
	if err != nil {
		return nil, err
	}
	return out.Domain, nil
}

type ruleTest struct {
	trial
	YAML string `json:"yaml"`
}

type matchLine struct {
	Object  string `json:"object"`
	Message string `json:"message"`
}

type ruleResult struct {
	ID      string      `json:"id"`
	Domain  string      `json:"domain"`
	Status  string      `json:"status"`
	Reason  string      `json:"reason,omitempty"`
	Checked int         `json:"checked"`
	Unread  int         `json:"unread"`
	Matches []matchLine `json:"matches"`
}

func (s *Server) handleRuleTest(w http.ResponseWriter, r *http.Request) {
	var req ruleTest
	if err := decodeMax(w, r, &req, maxEditorBody); err != nil {
		fail(w, err)
		return
	}
	exclusive(s, w, func() (ruleResult, error) {
		var none ruleResult
		rule, engine, _, err := parseDraft(req.YAML)
		if err != nil {
			return none, err
		}
		a, err := s.analyzeOne(req.trial, func(ses *svc.Session) error {
			ses.Engine, ses.Rules = engine, []*rules.Rule{rule}
			return nil
		})
		if err != nil {
			return none, err
		}
		out := ruleResult{ID: rule.ID, Domain: a.Snapshot.Domain.DNSName, Matches: []matchLine{}}
		for _, f := range a.Findings {
			if f.RuleID != rule.ID {
				continue
			}
			out.Status, out.Reason, out.Checked, out.Unread = f.Status, f.Reason, f.Checked, len(f.Unread)
			for _, m := range f.Matches {
				out.Matches = append(out.Matches, matchLine{m.Object, m.Message})
			}
		}
		return out, nil
	})
}

type ruleSave struct {
	YAML    string `json:"yaml"`
	Confirm bool   `json:"confirm"` // remplacer une règle ou un fichier existant
}

type saved struct {
	Path    string `json:"path,omitempty"`
	Applied bool   `json:"applied,omitempty"`
	// Confirm : question à confirmer avant d'écrire ; rien n'a été écrit.
	Confirm string `json:"confirm,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Signed  bool   `json:"signed,omitempty"` // une signature existe, devenue fausse
}

func (s *Server) handleRuleSave(w http.ResponseWriter, r *http.Request) {
	var req ruleSave
	if err := decodeMax(w, r, &req, maxEditorBody); err != nil {
		fail(w, err)
		return
	}
	exclusive(s, w, func() (saved, error) { return s.saveRule(req) })
}

func (s *Server) saveRule(req ruleSave) (saved, error) {
	var none saved
	rule, _, builtin, err := parseDraft(req.YAML)
	if err != nil {
		return none, err
	}
	// Un dossier déjà invalide est signalé avant d'y ajouter quoi que ce soit.
	loaded, err := s.editorRules()
	if err != nil {
		return none, err
	}
	// Le schéma borne l'identifiant ; Base le garde un simple nom de fichier.
	name := filepath.Base(rule.ID) + ".yaml"
	var questions []string
	for _, r := range loaded {
		if r.ID == rule.ID && r.External {
			name = filepath.FromSlash(r.Source) // même règle : même fichier
		}
	}
	path := filepath.Join(s.rulesFolder(), name)
	if _, err := os.Lstat(path); err == nil {
		questions = append(questions, "le fichier "+name+" existe déjà et sera remplacé")
	}
	if builtin {
		questions = append(questions, "la règle intégrée "+rule.ID+" sera remplacée par ce texte dans les analyses qui utilisent ce dossier")
	}
	if len(questions) > 0 && !req.Confirm {
		return saved{Confirm: strings.Join(questions, " ; ") + "."}, nil
	}
	if err := os.MkdirAll(s.rulesFolder(), 0o700); err != nil {
		return none, fmt.Errorf("dossier des règles : %w", err)
	}
	if err := fsutil.WriteFile(path, []byte(strings.ReplaceAll(req.YAML, "\r\n", "\n"))); err != nil {
		return none, fmt.Errorf("enregistrement de la règle : %w", err)
	}
	return saved{Path: path, Applied: s.opts.RulesDir != ""}, nil
}

// knownRules liste les identifiants qu'une exception peut viser.
func (s *Server) knownRules() (map[string]bool, error) {
	loaded, _, err := svc.LoadRules(s.opts.RulesDir)
	if err != nil {
		return nil, err
	}
	ent, err := rules.LoadEnterprise()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, r := range append(loaded, ent...) {
		known[r.ID] = true
	}
	return known, nil
}

// yamlName valide le nom d'un fichier d'exceptions du dossier de travail.
func yamlName(name string) error {
	lower := strings.ToLower(name)
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) || strings.HasPrefix(name, ".") ||
		!(strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")) {
		return svc.Invalid("nom de fichier refusé : %q (attendu : un nom en .yaml, sans chemin)", name)
	}
	return nil
}

type exceptionsFile struct {
	Exceptions []exceptions.Exception `json:"exceptions"`
	SHA256     string                 `json:"sha256"`
	Signed     bool                   `json:"signed"`
}

// handleExceptions lit un fichier pour le modifier. Les exceptions échues sont
// gardées telles quelles.
func (s *Server) handleExceptions(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	if err := yamlName(name); err != nil {
		fail(w, err)
		return
	}
	path, err := s.path(name)
	if err != nil {
		fail(w, err)
		return
	}
	data, err := svc.ReadLimited(path, 1<<20)
	if err != nil {
		fail(w, asInput(err))
		return
	}
	known, err := s.knownRules()
	if err != nil {
		fail(w, err)
		return
	}
	set, err := exceptions.Parse(data, known, time.Now())
	if err != nil {
		fail(w, &svc.InputError{Err: err})
		return
	}
	_, sigErr := os.Lstat(path + svc.SigSuffix)
	writeJSON(w, http.StatusOK, exceptionsFile{set.Items, fmt.Sprintf("%x", sha256.Sum256(data)), sigErr == nil})
}

// checked valide des exceptions saisies et rend le fichier à écrire.
func (s *Server) checked(items []exceptions.Exception) (*exceptions.Set, []byte, error) {
	known, err := s.knownRules()
	if err != nil {
		return nil, nil, err
	}
	raw, err := exceptions.Marshal(items)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	set, err := exceptions.Parse(raw, known, now)
	if err != nil {
		return nil, nil, &svc.InputError{Err: err}
	}
	// Réécrit la forme normalisée (espaces retirés, objets sans doublon).
	data, err := exceptions.Marshal(set.Items)
	if err != nil {
		return nil, nil, err
	}
	return set, data, nil
}

type exceptionsSave struct {
	File       string                 `json:"file"`
	SHA256     string                 `json:"sha256"` // du fichier lu ; vide : nouveau
	Exceptions []exceptions.Exception `json:"exceptions"`
}

func (s *Server) handleExceptionsSave(w http.ResponseWriter, r *http.Request) {
	var req exceptionsSave
	if err := decodeMax(w, r, &req, maxEditorBody); err != nil {
		fail(w, err)
		return
	}
	exclusive(s, w, func() (saved, error) { return s.saveExceptions(req) })
}

func (s *Server) saveExceptions(req exceptionsSave) (saved, error) {
	var none saved
	if err := yamlName(req.File); err != nil {
		return none, err
	}
	_, data, err := s.checked(req.Exceptions)
	if err != nil {
		return none, err
	}
	path := filepath.Join(s.opts.Dir, req.File)
	switch st, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
		if req.SHA256 != "" {
			return none, svc.Invalid("%s n'existe plus : rechargez la liste", req.File)
		}
	case err != nil:
		return none, err
	case !st.Mode().IsRegular():
		return none, svc.Invalid("%s n'est pas un fichier ordinaire", req.File)
	default:
		// Jamais d'écrasement d'un fichier non lu ou modifié depuis.
		old, err := svc.ReadLimited(path, 1<<20)
		if err != nil {
			return none, asInput(err)
		}
		if fmt.Sprintf("%x", sha256.Sum256(old)) != req.SHA256 {
			return none, svc.Invalid("%s existe déjà ou a changé depuis son ouverture : ouvrez-le, ou choisissez un autre nom", req.File)
		}
	}
	if err := fsutil.WriteFile(path, data); err != nil {
		return none, fmt.Errorf("enregistrement des exceptions : %w", err)
	}
	_, sigErr := os.Lstat(path + svc.SigSuffix)
	return saved{Path: path, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Signed: sigErr == nil}, nil
}

type exceptionsTest struct {
	trial
	Exceptions []exceptions.Exception `json:"exceptions"`
}

type exceptionsResult struct {
	Domain   string                  `json:"domain"`
	Score    float64                 `json:"score"`
	Accepted float64                 `json:"score_with_exceptions"`
	Items    []exceptions.ItemStatus `json:"items"`
	Warnings []string                `json:"warnings"`
}

// handleExceptionsTest applique les exceptions saisies à un snapshot. Rien
// n'est écrit ; aucune signature n'est demandée pour cet essai.
func (s *Server) handleExceptionsTest(w http.ResponseWriter, r *http.Request) {
	var req exceptionsTest
	if err := decodeMax(w, r, &req, maxEditorBody); err != nil {
		fail(w, err)
		return
	}
	exclusive(s, w, func() (exceptionsResult, error) {
		var none exceptionsResult
		set, data, err := s.checked(req.Exceptions)
		if err != nil {
			return none, err
		}
		set.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
		a, err := s.analyzeOne(req.trial, func(ses *svc.Session) error {
			own := set.Filter(func(rule string) bool { return !rules.IsEnterprise(rule) })
			ses.Exceptions = &svc.Exceptions{Set: own, Source: "essai", Now: time.Now()}
			return nil
		})
		if err != nil {
			return none, err
		}
		out := exceptionsResult{Domain: a.Snapshot.Domain.DNSName, Score: a.Report.Score.Score,
			Accepted: a.Report.Score.Score, Items: []exceptions.ItemStatus{}, Warnings: []string{}}
		if a.Report.ScoreWithExceptions != nil {
			out.Accepted = a.Report.ScoreWithExceptions.Score
		}
		if a.Applied != nil {
			out.Items = append(out.Items, a.Applied.Items...)
			out.Warnings = append(out.Warnings, a.Applied.Warnings...)
		}
		return out, nil
	})
}
