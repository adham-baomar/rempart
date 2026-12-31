// internal/ui/collect.go
//
// Écran « Collecte » : diagnostic puis collecte, l'une ou l'autre avec
// l'identité de la session (SSPI ou ticket Kerberos). Aucun mot de passe ne
// passe par le navigateur. La collecte tourne en tâche de fond ; la page lit
// son avancement et peut l'annuler.
package ui

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/collector"
)

// CollectRequest est ce que la page peut choisir. Tout le reste (certificats,
// DNS, dossier) est fixé au lancement de « rempart ui ».
type CollectRequest struct {
	Domain string   `json:"domain"`
	Server string   `json:"server"`
	Auth   string   `json:"auth"`
	Forest bool     `json:"forest"`
	Probes []string `json:"probes"`
}

// DoctorCheck est une ligne du diagnostic.
type DoctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // ok, attention, échec, ignoré
	Detail      string `json:"detail"`
	Fix         string `json:"fix,omitempty"`
	Unevaluated int    `json:"unevaluated,omitempty"`
}

// DoctorResult est le diagnostic complet.
type DoctorResult struct {
	Checks      []DoctorCheck `json:"checks"`
	Blocked     bool          `json:"blocked"`
	Unevaluated int           `json:"unevaluated"`
	Rules       int           `json:"rules"`
}

// Collector exécute la collecte et le diagnostic ; « rempart ui » le fournit
// avec le même code que « collect » et « doctor ».
type Collector interface {
	// Auths : méthodes sans mot de passe disponibles, la première par défaut.
	Auths() []string
	// DefaultDomain : domaine du poste, vide s'il est inconnu.
	DefaultDomain() string
	Doctor(ctx context.Context, req CollectRequest, dir string) (DoctorResult, error)
	// Collect écrit le snapshot dans dir et rend son nom et son résumé. Un
	// nom non vide avec une erreur : collecte partielle, fichier écrit.
	Collect(ctx context.Context, req CollectRequest, dir string, progress func(collector.Step), warn func(string)) (file, summary string, err error)
}

// maxWarnings borne les avertissements gardés pour la page.
const maxWarnings = 50

// job est la collecte en cours, ou la dernière.
type job struct {
	mu       sync.Mutex
	running  bool
	step     collector.Step
	start    time.Time
	elapsed  time.Duration
	warnings []string
	file     string
	summary  string
	err      string
	cancel   context.CancelFunc
}

type jobState struct {
	Running  bool     `json:"running"`
	Step     int      `json:"step"`
	Total    int      `json:"total"`
	Label    string   `json:"label"`
	Domain   string   `json:"domain"`
	Entries  int64    `json:"entries"`
	Seconds  int      `json:"seconds"`
	Warnings []string `json:"warnings"`
	File     string   `json:"file"`
	Summary  string   `json:"summary"`
	Error    string   `json:"error"`
}

func (j *job) state() jobState {
	j.mu.Lock()
	defer j.mu.Unlock()
	st := jobState{
		Running: j.running, Step: j.step.N, Total: j.step.Total, Label: j.step.Label, Domain: j.step.Domain,
		Warnings: append([]string{}, j.warnings...), File: j.file, Summary: j.summary, Error: j.err,
	}
	if j.step.Entries != nil {
		st.Entries = j.step.Entries()
	}
	d := j.elapsed
	if j.running {
		d = time.Since(j.start)
	}
	st.Seconds = int(d.Seconds())
	return st
}

var (
	domainName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)
	serverName = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,260}$`)
	probeNames = []string{"web", "pki", "rpc"}
)

func (s *Server) collectRequest(w http.ResponseWriter, r *http.Request) (CollectRequest, error) {
	var req CollectRequest
	if s.opts.Collector == nil {
		return req, svc.Invalid("collecte indisponible dans cette interface")
	}
	if err := decode(w, r, &req); err != nil {
		return req, err
	}
	req.Domain, req.Server = strings.TrimSpace(req.Domain), strings.TrimSpace(req.Server)
	switch {
	case req.Domain == "" && req.Server == "":
		return req, svc.Invalid("indiquer le domaine ou un contrôleur de domaine")
	case req.Domain != "" && !domainName.MatchString(req.Domain):
		return req, svc.Invalid("nom de domaine invalide : %q", req.Domain)
	case req.Server != "" && !serverName.MatchString(req.Server):
		return req, svc.Invalid("nom de contrôleur de domaine invalide : %q", req.Server)
	case !slices.Contains(s.opts.Collector.Auths(), req.Auth):
		return req, svc.Invalid("authentification non disponible : %q", req.Auth)
	}
	for _, p := range req.Probes {
		if !slices.Contains(probeNames, p) {
			return req, svc.Invalid("sonde inconnue : %q", p)
		}
	}
	return req, nil
}

func (s *Server) handleCollectSetup(w http.ResponseWriter, _ *http.Request) {
	out := struct {
		Auths  []string `json:"auths"`
		Domain string   `json:"domain"`
		State  jobState `json:"state"`
	}{Auths: []string{}, State: s.collect.state()}
	if c := s.opts.Collector; c != nil {
		out.Auths, out.Domain = c.Auths(), c.DefaultDomain()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCollectState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.collect.state())
}

func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	req, err := s.collectRequest(w, r)
	if err != nil {
		fail(w, err)
		return
	}
	res, err := s.opts.Collector.Doctor(r.Context(), req, s.opts.Dir)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCollect(w http.ResponseWriter, r *http.Request) {
	req, err := s.collectRequest(w, r)
	if err != nil {
		fail(w, err)
		return
	}
	j := &s.collect
	j.mu.Lock()
	if j.running {
		j.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "une collecte est déjà en cours"})
		return
	}
	if s.base.Err() != nil {
		j.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "l'interface se ferme"})
		return
	}
	// La collecte survit à la requête ; elle s'arrête avec le serveur.
	ctx, cancel := context.WithCancel(s.base)
	j.running, j.cancel, j.start = true, cancel, time.Now()
	j.step, j.warnings, j.file, j.summary, j.err = collector.Step{}, nil, "", "", ""
	s.jobs.Add(1)
	j.mu.Unlock()
	// Une collecte en cours n'est pas de l'inactivité.
	s.mu.Lock()
	s.inflight++
	s.mu.Unlock()
	go s.runCollect(ctx, cancel, req)
	writeJSON(w, http.StatusAccepted, j.state())
}

func (s *Server) runCollect(ctx context.Context, cancel context.CancelFunc, req CollectRequest) {
	defer s.jobs.Done()
	defer cancel()
	j := &s.collect
	progress := func(st collector.Step) {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.step = st
	}
	warn := func(msg string) {
		j.mu.Lock()
		defer j.mu.Unlock()
		if len(j.warnings) < maxWarnings {
			j.warnings = append(j.warnings, msg)
		}
	}
	file, summary, err := s.opts.Collector.Collect(ctx, req, s.opts.Dir, progress, warn)

	j.mu.Lock()
	j.running, j.elapsed = false, time.Since(j.start)
	j.step.Entries = nil
	if file != "" {
		j.file, j.summary = filepath.Base(file), summary
	}
	switch {
	case errors.Is(err, context.Canceled):
		j.err = "collecte annulée, aucun fichier écrit"
	case err != nil:
		j.err = err.Error()
	}
	j.mu.Unlock()

	s.mu.Lock()
	s.inflight--
	s.last = time.Now()
	s.mu.Unlock()
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	var none struct{}
	if err := decode(w, r, &none); err != nil {
		fail(w, err)
		return
	}
	j := &s.collect
	j.mu.Lock()
	if j.running {
		j.cancel()
	}
	j.mu.Unlock()
	writeJSON(w, http.StatusOK, j.state())
}
