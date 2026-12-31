// internal/ui/api.go
//
// Points d'accès de l'écran Résultats : liste des fichiers, analyse, rapport
// HTML et exports. L'analyse est celle de « rempart analyze » (internal/app).
package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
)

const (
	maxBody      = 16 << 10
	reportPrefix = "rapport-"
)

// document est ce qu'un rapport de domaine et un rapport de forêt savent
// écrire.
type document interface {
	WriteHTML(io.Writer) error
	WriteHTMLFile(string) error
	WriteFile(string) error
	WriteCSVFile(string, report.CSVOptions) error
	WriteMatrixCSVFile(string, report.CSVOptions) error
	WriteSARIFFile(string) error
}

// stored est le dernier résultat, gardé en mémoire pour le rapport et les
// exports.
type stored struct {
	id    string
	scope string
	doc   document
}

type analyzeRequest struct {
	File       string `json:"file"`
	Domain     string `json:"domain"`
	Exceptions string `json:"exceptions"`
	Emergency  string `json:"emergency"` // comptes séparés par des virgules
}

type domainLine struct {
	Name       string  `json:"name"`
	Score      float64 `json:"score"`
	Level      int     `json:"level"`
	Indicative bool    `json:"indicative"`
	Failing    int     `json:"failing"`
}

type summary struct {
	ID         string         `json:"id"`
	Scope      string         `json:"scope"`
	Forest     bool           `json:"forest"`
	Score      float64        `json:"score"`
	Level      int            `json:"level"`
	Indicative string         `json:"indicative,omitempty"`
	Accepted   *float64       `json:"score_with_exceptions,omitempty"`
	Counts     map[string]int `json:"counts"`
	Domains    []domainLine   `json:"domains"`
	Warnings   []string       `json:"warnings"`
	Views      []domainView   `json:"views"` // détail par domaine (tableau de bord)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fail répond 400 à une demande à corriger, 500 à une panne.
func fail(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	var ie *svc.InputError
	if errors.As(err, &ie) {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	return decodeMax(w, r, v, maxBody)
}

// decodeMax est decode avec une autre taille maximale (éditeurs).
func decodeMax(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return svc.Invalid("type de contenu attendu : application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return svc.Invalid("demande illisible : %v", err)
	}
	return nil
}

func (s *Server) handleFiles(w http.ResponseWriter, _ *http.Request) {
	list, err := s.list()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	var req analyzeRequest
	if err := decode(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if !s.work.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "une analyse est déjà en cours"})
		return
	}
	defer s.work.Unlock()
	sum, res, err := s.analyze(req)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	s.result = res
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) analyze(req analyzeRequest) (summary, *stored, error) {
	var none summary
	path, err := s.path(req.File)
	if err != nil {
		return none, nil, err
	}
	cfg := svc.Config{
		RulesDir: s.opts.RulesDir, ExceptionSigners: s.opts.ExceptionSigners,
		PatchTable: s.opts.PatchTable, PatchSigners: s.opts.PatchSigners,
	}
	for _, a := range strings.Split(req.Emergency, ",") {
		if a = strings.TrimSpace(a); a != "" {
			cfg.EmergencyAccounts = append(cfg.EmergencyAccounts, a)
		}
	}
	if req.Exceptions != "" {
		if cfg.Exceptions, err = s.path(req.Exceptions); err != nil {
			return none, nil, err
		}
	} else if cfg.ExceptionSigners != "" {
		// Les signataires ne valent que pour un fichier choisi.
		cfg.ExceptionSigners = ""
	}
	opener := &svc.Opener{Identity: s.opts.Identity, Passphrase: s.opts.Passphrase, Notice: s.opts.Log}
	in, err := opener.Open(path)
	if err != nil {
		return none, nil, asInput(err)
	}
	ses, err := svc.Prepare(cfg, opener.Read)
	if err != nil {
		return none, nil, err
	}
	out, err := svc.Run(in, req.Domain, ses, s.opts.Version)
	if err != nil {
		return none, nil, err
	}
	id, err := randomString()
	if err != nil {
		return none, nil, err
	}
	sum := summary{ID: id, Counts: map[string]int{}, Domains: []domainLine{}, Warnings: []string{}, Views: []domainView{}}
	count := func(fs []rules.Finding) {
		for _, f := range fs {
			sum.Counts[f.Status]++
		}
	}
	res := &stored{id: id}
	// Catalogue modifié par --rules-dir : signalé comme par « analyze ».
	sum.Warnings = append(sum.Warnings, ses.Provenance.Warnings()...)
	if out.Domain != nil {
		rep := out.Domain.Report
		sum.Scope, res.doc = out.Domain.Snapshot.Domain.DNSName, rep
		sum.Score, sum.Level = rep.Score.Score, rep.Score.Level
		if rep.Score.Indicative {
			sum.Indicative = rep.Score.IndicativeReason
		}
		if rep.ScoreWithExceptions != nil {
			v := rep.ScoreWithExceptions.Score
			sum.Accepted = &v
		}
		count(out.Domain.Findings)
		sum.Views = append(sum.Views, newDomainView(rep, rep.Executive))
		sum.Warnings = append(sum.Warnings, out.Domain.Enriched.Warnings...)
	} else {
		fr := out.Forest
		sum.Forest, sum.Scope, res.doc = true, fr.Forest.RootDomain, fr
		sum.Score, sum.Level = fr.Score.Score, fr.Score.Level
		if fr.Score.Indicative {
			sum.Indicative = fr.Score.IndicativeReason
		}
		for _, d := range fr.Forest.Domains {
			if d.Collected {
				sum.Domains = append(sum.Domains, domainLine{Name: d.DNSName, Score: d.Score, Level: d.Level, Indicative: d.Indicative, Failing: d.Failing})
			}
		}
		for _, a := range out.Domains {
			count(a.Findings)
			sum.Warnings = append(sum.Warnings, a.Enriched.Warnings...)
		}
		sum.Warnings = append(sum.Warnings, fr.Forest.Warnings...)
		// La synthèse des coupures n'est pas dans un rapport de forêt : elle
		// est calculée ici pour la vue Direction, sans modifier le rapport.
		// En dernier : ce calcul modifie les snapshots en mémoire.
		opts := ses.Options
		opts.Forest = enrich.NewForestContext(in.Forest)
		for _, rep := range fr.Domains {
			var exec *report.Executive
			for _, a := range out.Domains {
				if a.Report == rep {
					exec = svc.Executive(a, ses.Engine, opts, s.opts.Version)
				}
			}
			sum.Views = append(sum.Views, newDomainView(rep, exec))
		}
	}
	res.scope = sum.Scope
	return sum, res, nil
}

// asInput : un snapshot illisible ou abîmé est à corriger par l'utilisateur.
func asInput(err error) error {
	var ie *svc.InputError
	if errors.As(err, &ie) {
		return err
	}
	return &svc.InputError{Err: err}
}

func (s *Server) lookup(id string) *stored {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.result == nil || s.result.id != id {
		return nil
	}
	return s.result
}

// handleReport sert le rapport HTML autonome, identique à « analyze --html ».
// Sa propre CSP (balise meta, empreintes du script et du style) s'applique.
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	res := s.lookup(r.PathValue("id"))
	if res == nil {
		http.Error(w, "rapport périmé : relancez l'analyse", http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "frame-ancestors 'self'")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Content-Type", "text/html; charset=utf-8")
	if err := res.doc.WriteHTML(w); err != nil {
		fmt.Fprintln(s.opts.Log, "rempart : rapport HTML :", err)
	}
}

type exportRequest struct {
	ID     string `json:"id"`
	Format string `json:"format"`
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// handleExport écrit un export dans le dossier de travail, avec les mêmes
// droits restreints que la ligne de commande (rien ne passe par le dossier de
// téléchargement du navigateur).
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	var req exportRequest
	if err := decode(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	res := s.lookup(req.ID)
	if res == nil {
		fail(w, svc.Invalid("résultat périmé : relancez l'analyse"))
		return
	}
	csv := report.CSVOptions{Delimiter: ';'}
	var suffix string
	var write func(string) error
	switch req.Format {
	case "html":
		suffix, write = ".html", res.doc.WriteHTMLFile
	case "json":
		suffix, write = ".json", res.doc.WriteFile
	case "sarif":
		suffix, write = ".sarif", res.doc.WriteSARIFFile
	case "csv":
		suffix, write = ".csv", func(p string) error { return res.doc.WriteCSVFile(p, csv) }
	case "matrix":
		suffix, write = "-matrice.csv", func(p string) error { return res.doc.WriteMatrixCSVFile(p, csv) }
	default:
		fail(w, svc.Invalid("format d'export inconnu : %q", req.Format))
		return
	}
	name := reportPrefix + unsafeChars.ReplaceAllString(res.scope, "_") + "-" + time.Now().Format("20060102-150405") + suffix
	if err := write(filepath.Join(s.opts.Dir, name)); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"file": name})
}
