// internal/ui/server.go
//
// Package ui sert l'interface locale de « rempart ui » : un serveur HTTP sur
// 127.0.0.1, des pages embarquées dans le binaire, aucune ressource externe.
//
// Protections : écoute sur la boucle locale seulement ; jeton à usage unique
// échangé contre un cookie HttpOnly SameSite=Strict ; en-tête Host exigé
// (contre le « DNS rebinding ») ; en-tête Origin exigé pour toute écriture ;
// CSP stricte ; fichiers limités au dossier de travail ; aucun secret dans le
// navigateur ; arrêt après une période d'inactivité.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed assets
var assets embed.FS

// appCSP : seules les ressources servies par ce serveur sont admises.
const appCSP = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; " +
	"frame-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// Options règle le serveur.
type Options struct {
	// Dir : dossier de travail ; l'interface ne lit et n'écrit que là.
	Dir string
	// Version de Rempart, écrite dans les rapports.
	Version string
	// Port d'écoute ; 0 : choisi par le système.
	Port int
	// IdleTimeout : arrêt après cette durée sans requête ; 0 : jamais.
	IdleTimeout time.Duration

	// Fixés au lancement, jamais modifiables depuis le navigateur.
	Identity         string
	Passphrase       func() (string, error)
	RulesDir         string
	ExceptionSigners string
	PatchTable       string
	PatchSigners     string
	Emergency        []string
	// ReferenceSigners : la référence comparée doit être signée par eux.
	ReferenceSigners string
	// Collector : écran « Collecte » ; nil : indisponible.
	Collector Collector

	// Log reçoit les messages destinés au terminal.
	Log io.Writer
}

// Server est l'interface locale, prête à servir.
type Server struct {
	opts     Options
	listener net.Listener
	host     string // « 127.0.0.1:port », seul en-tête Host admis
	cookie   string // nom du cookie, propre au port

	mu       sync.Mutex
	token    string // jeton d'ouverture, vide une fois utilisé
	session  string // valeur du cookie
	last     time.Time
	inflight int
	result   *stored

	// work interdit deux analyses simultanées.
	work sync.Mutex

	// collect est la collecte en cours ; base l'annule à la fermeture.
	collect job
	base    context.Context
	abort   context.CancelFunc
	jobs    sync.WaitGroup
}

// New ouvre le port d'écoute. Serve doit être appelée ensuite.
func New(o Options) (*Server, error) {
	if o.Log == nil {
		o.Log = io.Discard
	}
	dir, err := filepath.Abs(o.Dir)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("dossier de travail introuvable : %s", o.Dir)
	}
	o.Dir = dir
	token, err := randomString()
	if err != nil {
		return nil, err
	}
	session, err := randomString()
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", o.Port))
	if err != nil {
		return nil, fmt.Errorf("écoute sur 127.0.0.1 : %w", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	base, abort := context.WithCancel(context.Background())
	return &Server{
		opts: o, listener: l,
		base: base, abort: abort,
		host:    fmt.Sprintf("127.0.0.1:%d", port),
		cookie:  fmt.Sprintf("rempart_ui_%d", port),
		token:   token,
		session: session,
		last:    time.Now(),
	}, nil
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("tirage aléatoire : %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// URL est l'adresse d'ouverture, avec son jeton à usage unique.
func (s *Server) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return "http://" + s.host + "/?t=" + s.token
}

// Dir est le dossier de travail absolu.
func (s *Server) Dir() string { return s.opts.Dir }

// Serve sert l'interface jusqu'à l'annulation de ctx ou l'inactivité.
func (s *Server) Serve(ctx context.Context) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(s.listener) }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	// Aucune collecte ne survit au serveur : fichier complet ou aucun.
	defer func() {
		s.collect.mu.Lock()
		s.abort()
		s.collect.mu.Unlock()
		s.jobs.Wait()
	}()
	for {
		select {
		case err := <-done:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-ctx.Done():
			return s.stop(srv, ctx.Err())
		case <-tick.C:
			if s.idle() {
				fmt.Fprintf(s.opts.Log, "rempart : interface fermée après %s d'inactivité\n", s.opts.IdleTimeout)
				return s.stop(srv, nil)
			}
		}
	}
}

func (s *Server) stop(srv *http.Server, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
	}
	return cause
}

func (s *Server) idle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opts.IdleTimeout > 0 && s.inflight == 0 && time.Since(s.last) > s.opts.IdleTimeout
}

// Handler applique les protections puis route la requête.
func (s *Server) Handler() http.Handler {
	static, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err) // répertoire embarqué à la compilation
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		data, err := fs.ReadFile(static, "index.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})
	files := http.FileServerFS(static)
	mux.Handle("GET /app.js", files)
	mux.Handle("GET /editor.js", files)
	mux.Handle("GET /app.css", files)
	mux.HandleFunc("GET /api/files", s.handleFiles)
	mux.HandleFunc("POST /api/analyze", s.handleAnalyze)
	mux.HandleFunc("POST /api/export", s.handleExport)
	mux.HandleFunc("GET /report/{id}", s.handleReport)
	mux.HandleFunc("GET /api/collect/setup", s.handleCollectSetup)
	mux.HandleFunc("GET /api/collect", s.handleCollectState)
	mux.HandleFunc("POST /api/collect", s.handleCollect)
	mux.HandleFunc("POST /api/collect/cancel", s.handleCancel)
	mux.HandleFunc("POST /api/doctor", s.handleDoctor)
	mux.HandleFunc("POST /api/compare", s.handleCompare)
	mux.HandleFunc("POST /api/simulate", s.handleSimulate)
	mux.HandleFunc("POST /api/suggest", s.handleSuggest)
	mux.HandleFunc("GET /api/rules", s.handleRules)
	mux.HandleFunc("GET /api/rules/source", s.handleRuleSource)
	mux.HandleFunc("POST /api/rules/test", s.handleRuleTest)
	mux.HandleFunc("POST /api/rules/save", s.handleRuleSave)
	mux.HandleFunc("GET /api/exceptions", s.handleExceptions)
	mux.HandleFunc("POST /api/exceptions/test", s.handleExceptionsTest)
	mux.HandleFunc("POST /api/exceptions/save", s.handleExceptionsSave)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", appCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if r.Host != s.host {
			http.Error(w, "requête refusée : en-tête Host inattendu", http.StatusMisdirectedRequest)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
			http.Error(w, "requête refusée : origine étrangère", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("Origin") != "http://"+s.host {
			http.Error(w, "requête refusée : en-tête Origin inattendu", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Has("t") {
			s.login(w, r)
			return
		}
		if !s.authorized(r) {
			http.Error(w, "session absente : ouvrez l'adresse affichée par « rempart ui », ou relancez la commande", http.StatusForbidden)
			return
		}
		s.mu.Lock()
		s.inflight++
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.inflight--
			s.last = time.Now()
			s.mu.Unlock()
		}()
		mux.ServeHTTP(w, r)
	})
}

// login échange le jeton d'ouverture contre le cookie de session, une fois.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.authorized(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	got := r.URL.Query().Get("t")
	s.mu.Lock()
	ok := r.Method == http.MethodGet && s.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
	if ok {
		s.token = ""
		s.last = time.Now()
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "jeton refusé ou déjà utilisé : relancez « rempart ui »", http.StatusForbidden)
		return
	}
	// Pas d'attribut Secure : le serveur parle HTTP sur la boucle locale.
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: s.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode}) // #nosec G124
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) authorized(r *http.Request) bool {
	c, err := r.Cookie(s.cookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(c.Value)), []byte(s.session)) == 1
}
