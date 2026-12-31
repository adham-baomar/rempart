// internal/ui/compare.go
//
// Écrans « Comparer » et « Simuler » : dérive du Tier 0 et évolution des règles
// entre deux snapshots (« drift » et « diff »), retraits simulés et plan de
// coupures (« simulate »). Rien n'est écrit dans l'annuaire ni sur le disque.
package ui

import (
	"net/http"
	"strings"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/drift"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/simulate"
)

const (
	maxChanges     = 20
	defaultSuggest = 5
)

type compareRequest struct {
	Reference string `json:"reference"`
	Current   string `json:"current"`
	Domain    string `json:"domain"`
	Emergency string `json:"emergency"`
}

type compareResult struct {
	Drift *drift.Report `json:"drift"`
	Rules *report.Diff  `json:"diff"`
}

type simulateRequest struct {
	File      string            `json:"file"`
	Domain    string            `json:"domain"`
	Emergency string            `json:"emergency"`
	Changes   []simulate.Change `json:"changes"`
}

type simulateResult struct {
	Outcome *simulate.Outcome `json:"outcome,omitempty"`
	Plan    *simulate.Plan    `json:"plan,omitempty"`
}

// config reprend les réglages fixés au lancement et les comptes de secours.
func (s *Server) config(emergency string) svc.Config {
	cfg := svc.Config{RulesDir: s.opts.RulesDir, PatchTable: s.opts.PatchTable, PatchSigners: s.opts.PatchSigners}
	for _, a := range strings.Split(emergency, ",") {
		if a = strings.TrimSpace(a); a != "" {
			cfg.EmergencyAccounts = append(cfg.EmergencyAccounts, a)
		}
	}
	return cfg
}

func (s *Server) opener() *svc.Opener {
	return &svc.Opener{Identity: s.opts.Identity, Passphrase: s.opts.Passphrase, Notice: s.opts.Log}
}

// exclusive exécute un calcul lourd, un seul à la fois.
func exclusive[T any](s *Server, w http.ResponseWriter, run func() (T, error)) {
	if !s.work.TryLock() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "une analyse est déjà en cours"})
		return
	}
	defer s.work.Unlock()
	out, err := run()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	var req compareRequest
	if err := decode(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	exclusive(s, w, func() (compareResult, error) { return s.compare(req) })
}

func (s *Server) compare(req compareRequest) (compareResult, error) {
	var none compareResult
	var paths [2]string
	for i, name := range []string{req.Reference, req.Current} {
		p, err := s.path(name)
		if err != nil {
			return none, err
		}
		paths[i] = p
	}
	cfg := s.config(req.Emergency)
	ses, err := svc.Prepare(cfg, s.opener().Read)
	if err != nil {
		return none, err
	}
	dr, err := svc.Drift(s.opener(), svc.DriftRequest{
		Reference: paths[0], Current: paths[1], Domain: req.Domain,
		Signers: s.opts.ReferenceSigners, Options: ses.Options,
	})
	if err != nil {
		return none, asInput(err)
	}
	// Les règles qui changent : les deux snapshots analysés par le même moteur.
	var reports [2]*report.Report
	for i, p := range paths {
		in, err := s.opener().Open(p)
		if err != nil {
			return none, asInput(err)
		}
		out, err := svc.Run(in, dr.Domain, ses, s.opts.Version)
		if err != nil {
			return none, err
		}
		reports[i] = out.Domain.Report
	}
	diff, err := report.Compare(reports[0], reports[1], false)
	if err != nil {
		return none, asInput(err)
	}
	return compareResult{Drift: dr, Rules: diff}, nil
}

func (s *Server) simulation(w http.ResponseWriter, r *http.Request, suggest bool) {
	var req simulateRequest
	if err := decode(w, r, &req); err != nil {
		fail(w, err)
		return
	}
	if len(req.Changes) > maxChanges || (!suggest && len(req.Changes) == 0) {
		fail(w, svc.Invalid("de 1 à %d retraits", maxChanges))
		return
	}
	for _, c := range req.Changes {
		if strings.TrimSpace(c.Source) == "" || strings.TrimSpace(c.Target) == "" {
			fail(w, svc.Invalid("chaque retrait demande une source et une cible"))
			return
		}
	}
	exclusive(s, w, func() (simulateResult, error) {
		var res simulateResult
		path, err := s.path(req.File)
		if err != nil {
			return res, err
		}
		opener := s.opener()
		in, err := opener.Open(path)
		if err != nil {
			return res, asInput(err)
		}
		snap, err := in.Select(req.Domain)
		if err != nil {
			return res, &svc.InputError{Err: err}
		}
		ses, err := svc.Prepare(s.config(req.Emergency), opener.Read)
		if err != nil {
			return res, err
		}
		sim := svc.Simulator{Engine: ses.Engine, Options: ses.Options, Forest: in.Forest, Version: s.opts.Version}
		if suggest {
			res.Plan, err = sim.Suggest(snap, defaultSuggest, req.Changes)
		} else {
			res.Outcome, err = sim.Apply(snap, req.Changes)
		}
		return res, err
	})
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) { s.simulation(w, r, false) }

func (s *Server) handleSuggest(w http.ResponseWriter, r *http.Request) { s.simulation(w, r, true) }
