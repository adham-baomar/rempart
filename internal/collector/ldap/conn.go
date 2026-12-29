// internal/collector/ldap/conn.go
//
// Connexion LDAP en lecture seule vers un contrôleur de domaine.
//
//   - Découverte des DC par DNS (SRV _ldap._tcp[.<site>._sites].dc._msdcs.<domaine>),
//     éventuellement via un serveur DNS explicite (poste hors domaine).
//   - Trois transports : LDAPS (636, défaut), StartTLS (389) et LDAP en clair (389,
//     réservé au lab ou à un bind SASL signé/scellé).
//   - Vérification stricte des certificats, CA interne ajoutable (--ca-file).
//   - Garantie de lecture seule : le *ldap.Conn de go-ldap est un champ non exporté ;
//     le type Conn n'expose que des opérations de recherche. Aucune méthode
//     Add/Modify/Delete/ModifyDN/PasswordModify n'est atteignable hors de ce package,
//     et l'analyseur tools/forbidwrite interdit leur usage dans ce package.
//
// L'authentification (simple, NTLM, Kerberos, SSPI) est traitée dans auth.go et la
// pagination dans paging.go ; ils s'appuient sur les primitives définies ici.
package ldap

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

// Transport choisit la couche de transport LDAP.
type Transport string

const (
	TransportLDAPS    Transport = "ldaps"    // TLS dès la connexion, port 636
	TransportStartTLS Transport = "starttls" // LDAP 389 puis extension StartTLS
	TransportLDAP     Transport = "ldap"     // clair, port 389
)

const (
	defaultLDAPPort       = 389
	defaultLDAPSPort      = 636
	defaultDialTimeout    = 10 * time.Second
	defaultRequestTimeout = 2 * time.Minute
	defaultMaxCandidates  = 5
	// searchBuffer est le nombre d'entrées mises en tampon entre le lecteur réseau
	// et le consommateur : il lisse les débits sans retenir toute la réponse en mémoire.
	searchBuffer = 256
)

// ParseTransport convertit une valeur de ligne de commande en Transport.
func ParseTransport(s string) (Transport, error) {
	switch t := Transport(strings.ToLower(strings.TrimSpace(s))); t {
	case TransportLDAPS, TransportStartTLS, TransportLDAP:
		return t, nil
	case "":
		return TransportLDAPS, nil
	default:
		return "", fmt.Errorf("transport LDAP inconnu %q (attendu : ldaps, starttls ou ldap)", s)
	}
}

// TLSOptions règle la vérification du certificat du DC.
type TLSOptions struct {
	// CAFile : fichier PEM contenant la ou les CA racines/intermédiaires de la PKI
	// interne, ajoutées au magasin système.
	CAFile string
	// ServerName remplace le nom attendu dans le certificat (utile quand on se
	// connecte par adresse IP ou par un alias DNS).
	ServerName string
	// InsecureSkipVerify désactive toute vérification. Réservé au lab : la
	// connexion est alors exposée à une interception, et un avertissement est journalisé.
	InsecureSkipVerify bool
	// MinVersion : version TLS minimale (défaut TLS 1.2).
	MinVersion uint16
}

// Options décrit comment atteindre un contrôleur de domaine.
type Options struct {
	// Domain : nom DNS du domaine (ex. corp.example.com). Requis sans Server.
	Domain string
	// Server : DC explicite, « hôte » ou « hôte:port ». Désactive la découverte DNS.
	Server string
	// Site : site AD à privilégier lors de la découverte DNS.
	Site string
	// DNSServer : serveur DNS à interroger (« 10.0.0.10 » ou « 10.0.0.10:53 »),
	// pour un poste d'audit qui n'utilise pas les DNS de l'AD.
	DNSServer string
	// Transport : ldaps (défaut), starttls ou ldap.
	Transport Transport
	// Port : force le port ; 0 = port standard du transport.
	Port int
	// DialTimeout borne la connexion TCP et la négociation TLS ; RequestTimeout
	// borne chaque requête LDAP (une page de résultats).
	DialTimeout    time.Duration
	RequestTimeout time.Duration
	// MaxCandidates : nombre maximal de DC essayés avant d'abandonner.
	MaxCandidates int
	TLS           TLSOptions
	Logger        *slog.Logger

	// resolver est injecté par les tests ; nil = résolveur construit depuis DNSServer.
	resolver srvResolver
}

// Target est un DC candidat.
type Target struct {
	Host   string // FQDN (sans point final) ou adresse IP
	Port   int
	Source string // "explicit", "srv-site" ou "srv-domain"
}

func (t Target) String() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// ConnInfo décrit la connexion établie. Elle est recopiée dans les métadonnées
// du snapshot pour prouver quel DC a été audité et avec quel niveau de protection.
type ConnInfo struct {
	Target        Target    `json:"target"`
	RemoteAddr    string    `json:"remote_addr"`
	Transport     Transport `json:"transport"`
	TLSVersion    string    `json:"tls_version,omitempty"`
	CipherSuite   string    `json:"cipher_suite,omitempty"`
	CertSubject   string    `json:"cert_subject,omitempty"`
	CertIssuer    string    `json:"cert_issuer,omitempty"`
	CertNotAfter  time.Time `json:"cert_not_after,omitempty"`
	CertSHA256    string    `json:"cert_sha256,omitempty"`
	TLSVerified   bool      `json:"tls_verified"`
	ConnectedAt   time.Time `json:"connected_at"`
	CandidatesTry int       `json:"candidates_tried"`
}

// Conn est une connexion LDAP en lecture seule.
type Conn struct {
	c              *goldap.Conn
	info           ConnInfo
	requestTimeout time.Duration
	log            *slog.Logger
	// dnsServer et dialTimeout : résolution des noms des DC (ResolveHost).
	dnsServer   string
	dialTimeout time.Duration
	// entries : entrées reçues depuis la connexion (progression).
	entries atomic.Int64
}

// EntriesRead renvoie le nombre d'entrées LDAP reçues depuis la connexion.
func (c *Conn) EntriesRead() int64 { return c.entries.Load() }

// Info renvoie les caractéristiques de la connexion.
func (c *Conn) Info() ConnInfo { return c.info }

// Close ferme la connexion (envoie un Unbind). Appel idempotent.
func (c *Conn) Close() error {
	if c == nil || c.c == nil || c.c.IsClosing() {
		return nil
	}
	return c.c.Close()
}

// SearchResult regroupe le résultat complet d'une recherche.
type SearchResult struct {
	Entries   []*goldap.Entry
	Referrals []string
	Controls  []goldap.Control
}

// StreamResult est renvoyé par SearchStream : les entrées ont été livrées au
// rappel, seuls les références et contrôles de réponse sont conservés.
type StreamResult struct {
	Referrals []string
	Controls  []goldap.Control
	Entries   int
}

// ErrStopSearch peut être renvoyée par le rappel de SearchStream pour arrêter la
// lecture sans que SearchStream ne renvoie d'erreur.
var ErrStopSearch = errors.New("arrêt de la recherche demandé")

// Search exécute une recherche et renvoie toutes les entrées en mémoire.
// Pour les grandes collections, préférer SearchStream (ou la pagination).
func (c *Conn) Search(ctx context.Context, req *goldap.SearchRequest) (*SearchResult, error) {
	res := &SearchResult{}
	sr, err := c.SearchStream(ctx, req, func(e *goldap.Entry) error {
		res.Entries = append(res.Entries, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	res.Referrals, res.Controls = sr.Referrals, sr.Controls
	return res, nil
}

// SearchStream exécute une recherche et livre chaque entrée à fn dès sa réception.
// L'annulation de ctx interrompt la lecture et renvoie ctx.Err(). Chaque appel est
// borné par RequestTimeout. Les références de continuation (autres partitions)
// ne sont pas suivies : elles sont renvoyées à l'appelant.
func (c *Conn) SearchStream(ctx context.Context, req *goldap.SearchRequest, fn func(*goldap.Entry) error) (StreamResult, error) {
	var out StreamResult
	if c == nil || c.c == nil {
		return out, errors.New("connexion LDAP non initialisée")
	}
	if req == nil {
		return out, errors.New("requête de recherche nulle")
	}
	if fn == nil {
		return out, errors.New("rappel de recherche nul")
	}

	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel() // libère aussi la goroutine de lecture de go-ldap en cas d'arrêt anticipé

	start := time.Now()
	resp := c.c.SearchAsync(ctx, req, searchBuffer)
	for resp.Next() {
		if e := resp.Entry(); e != nil {
			out.Entries++
			c.entries.Add(1)
			if err := fn(e); err != nil {
				if errors.Is(err, ErrStopSearch) {
					return out, nil
				}
				return out, err
			}
		}
		if ref := resp.Referral(); ref != "" {
			out.Referrals = append(out.Referrals, ref)
		}
		out.Controls = append(out.Controls, resp.Controls()...)
	}
	if err := resp.Err(); err != nil {
		return out, fmt.Errorf("recherche LDAP base=%q filtre=%q : %w", req.BaseDN, req.Filter, err)
	}
	// go-ldap ne signale pas l'annulation comme une erreur : on la vérifie ici.
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return out, fmt.Errorf("recherche LDAP base=%q : délai de %s dépassé : %w", req.BaseDN, c.requestTimeout, err)
		}
		return out, err
	}
	c.log.Debug("recherche LDAP terminée", "base", req.BaseDN, "filtre", req.Filter,
		"entrées", out.Entries, "références", len(out.Referrals), "durée", time.Since(start))
	return out, nil
}

// Dial découvre les DC candidats puis se connecte au premier qui répond.
// Aucune authentification n'est faite ici (voir auth.go).
func Dial(ctx context.Context, opts Options) (*Conn, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	tlsCfg, err := opts.TLS.build()
	if err != nil {
		return nil, err
	}
	if opts.Transport == TransportLDAP {
		opts.Logger.Warn("transport LDAP en clair : n'utiliser qu'en lab ou avec un bind Kerberos/NTLM signé et scellé")
	}
	if opts.TLS.InsecureSkipVerify && opts.Transport != TransportLDAP {
		opts.Logger.Warn("vérification du certificat TLS désactivée : la connexion peut être interceptée")
	}

	targets, err := Discover(ctx, opts)
	if err != nil {
		return nil, err
	}

	var errs []error
	for i, t := range targets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		opts.Logger.Debug("tentative de connexion", "dc", t.String(), "source", t.Source, "transport", opts.Transport)
		conn, err := dialTarget(ctx, t, opts, tlsCfg)
		if err == nil {
			conn.info.CandidatesTry = i + 1
			opts.Logger.Info("connecté au contrôleur de domaine", "dc", t.String(), "transport", opts.Transport,
				"tls", conn.info.TLSVersion, "adresse", conn.info.RemoteAddr)
			return conn, nil
		}
		opts.Logger.Warn("échec de connexion au DC", "dc", t.String(), "erreur", err)
		errs = append(errs, fmt.Errorf("%s : %w", t, err))
		// Une erreur de certificat sera la même sur tous les DC : inutile d'insister.
		if isTLSTrustError(err) {
			break
		}
	}
	return nil, fmt.Errorf("aucun contrôleur de domaine joignable : %w", errors.Join(errs...))
}

// Discover renvoie la liste ordonnée des DC à essayer.
func Discover(ctx context.Context, opts Options) ([]Target, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	port := opts.Port
	if port == 0 {
		port = opts.Transport.defaultPort()
	}

	if opts.Server != "" {
		host, p, err := splitHostPortOptional(opts.Server)
		if err != nil {
			return nil, err
		}
		if p != 0 {
			port = p
		}
		return []Target{{Host: host, Port: port, Source: "explicit"}}, nil
	}

	resolver := opts.resolver
	if resolver == nil {
		resolver = newResolver(opts.DNSServer, opts.DialTimeout)
	}

	var (
		targets []Target
		seen    = map[string]bool{}
		errs    []error
	)
	add := func(srvs []*net.SRV, source string) {
		for _, s := range srvs {
			host := strings.TrimSuffix(strings.ToLower(s.Target), ".")
			// Cible "." : le domaine déclare explicitement que le service n'existe pas.
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			// Le port SRV est celui de LDAP (389) : on applique celui du transport choisi.
			targets = append(targets, Target{Host: host, Port: port, Source: source})
		}
	}

	domain := strings.TrimSuffix(opts.Domain, ".")
	if opts.Site != "" {
		name := opts.Site + "._sites.dc._msdcs." + domain
		_, srvs, err := resolver.LookupSRV(ctx, "ldap", "tcp", name)
		if err != nil {
			opts.Logger.Warn("découverte par site impossible, repli sur tout le domaine", "site", opts.Site, "erreur", err)
			errs = append(errs, fmt.Errorf("SRV _ldap._tcp.%s : %w", name, err))
		}
		add(srvs, "srv-site")
	}
	name := "dc._msdcs." + domain
	_, srvs, err := resolver.LookupSRV(ctx, "ldap", "tcp", name)
	if err != nil {
		errs = append(errs, fmt.Errorf("SRV _ldap._tcp.%s : %w", name, err))
	}
	add(srvs, "srv-domain")

	if len(targets) == 0 {
		hint := "vérifier le nom de domaine, ou préciser --dns-server (DNS de l'AD) ou --server"
		if len(errs) == 0 {
			return nil, fmt.Errorf("aucun contrôleur de domaine trouvé pour %s (%s)", domain, hint)
		}
		return nil, fmt.Errorf("découverte des DC de %s impossible (%s) : %w", domain, hint, errors.Join(errs...))
	}
	if len(targets) > opts.MaxCandidates {
		targets = targets[:opts.MaxCandidates]
	}
	return targets, nil
}

// dialTarget établit la connexion TCP, la couche TLS éventuelle, puis démarre
// le client go-ldap.
func dialTarget(ctx context.Context, t Target, opts Options, base *tls.Config) (*Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, opts.DialTimeout)
	defer cancel()

	d := net.Dialer{Timeout: opts.DialTimeout, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(dialCtx, "tcp", t.String())
	if err != nil {
		return nil, err
	}

	cfg := base.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = t.Host
	}

	var lc *goldap.Conn
	switch opts.Transport {
	case TransportLDAPS:
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(dialCtx); err != nil {
			_ = raw.Close()
			if dialCtx.Err() != nil && ctx.Err() == nil {
				return nil, handshakeTimeout("TLS", opts.DialTimeout, err)
			}
			return nil, explainTLSError(err, cfg.ServerName)
		}
		lc = goldap.NewConn(tc, true)
		lc.Start()

	case TransportStartTLS:
		lc = goldap.NewConn(raw, false)
		lc.Start()
		lc.SetTimeout(opts.DialTimeout)
		// StartTLS de go-ldap n'accepte pas de contexte : on ferme la connexion si
		// le contexte expire pour débloquer la négociation.
		// go-ldap aplatit l'erreur de handshake en texte : on refait la vérification
		// nous-mêmes pour conserver l'erreur x509 typée et l'expliquer.
		stCfg, verifyErr := captureVerification(cfg)
		stop := context.AfterFunc(dialCtx, func() { _ = raw.Close() })
		err := lc.StartTLS(stCfg)
		stop()
		if err != nil {
			_ = lc.Close()
			if ctxErr := dialCtx.Err(); ctxErr != nil {
				if ctx.Err() == nil {
					return nil, handshakeTimeout("StartTLS", opts.DialTimeout, ctxErr)
				}
				return nil, fmt.Errorf("négociation StartTLS : %w", ctxErr)
			}
			if verr := verifyErr(); verr != nil {
				return nil, fmt.Errorf("négociation StartTLS : %w", explainTLSError(verr, cfg.ServerName))
			}
			return nil, fmt.Errorf("négociation StartTLS : %w", err)
		}

	case TransportLDAP:
		lc = goldap.NewConn(raw, false)
		lc.Start()
	}
	lc.SetTimeout(opts.RequestTimeout)

	info := ConnInfo{
		Target:      t,
		RemoteAddr:  raw.RemoteAddr().String(),
		Transport:   opts.Transport,
		ConnectedAt: time.Now().UTC(),
	}
	if st, ok := lc.TLSConnectionState(); ok {
		info.TLSVersion = tls.VersionName(st.Version)
		info.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
		info.TLSVerified = !base.InsecureSkipVerify
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			sum := sha256.Sum256(leaf.Raw)
			info.CertSHA256 = hex.EncodeToString(sum[:])
			info.CertSubject = leaf.Subject.String()
			info.CertIssuer = leaf.Issuer.String()
			info.CertNotAfter = leaf.NotAfter.UTC()
		}
	}

	return &Conn{c: lc, info: info, requestTimeout: opts.RequestTimeout, log: opts.Logger, dnsServer: opts.DNSServer, dialTimeout: opts.DialTimeout}, nil
}

// normalize applique les valeurs par défaut et valide les options.
func (o *Options) normalize() error {
	o.Domain = strings.TrimSpace(o.Domain)
	o.Server = strings.TrimSpace(o.Server)
	if o.Domain == "" && o.Server == "" {
		return errors.New("préciser le domaine (--domain) ou un contrôleur de domaine (--server)")
	}
	t, err := ParseTransport(string(o.Transport))
	if err != nil {
		return err
	}
	o.Transport = t
	if o.Port < 0 || o.Port > 65535 {
		return fmt.Errorf("port invalide : %d", o.Port)
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = defaultDialTimeout
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = defaultRequestTimeout
	}
	if o.MaxCandidates <= 0 {
		o.MaxCandidates = defaultMaxCandidates
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return nil
}

func (t Transport) defaultPort() int {
	if t == TransportLDAPS {
		return defaultLDAPSPort
	}
	return defaultLDAPPort
}

// build prépare la configuration TLS commune à toutes les tentatives.
func (o TLSOptions) build() (*tls.Config, error) {
	minVer := o.MinVersion
	if minVer == 0 {
		minVer = tls.VersionTLS12
	}
	cfg := &tls.Config{
		MinVersion:         minVer,
		ServerName:         o.ServerName,
		InsecureSkipVerify: o.InsecureSkipVerify, //nolint:gosec // option explicite, journalisée
	}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("lecture du fichier de CA : %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("aucun certificat PEM valide dans %s (exporter la CA au format Base64/PEM)", o.CAFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// ResolveHost résout un nom d'hôte avec le DNS utilisé pour la découverte.
func (c *Conn) ResolveHost(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.dialTimeout)
	defer cancel()
	r := net.DefaultResolver
	if nr, ok := newResolver(c.dnsServer, c.dialTimeout).(*net.Resolver); ok {
		r = nr
	}
	return r.LookupHost(ctx, host)
}

// srvResolver est la partie de net.Resolver utilisée pour la découverte.
type srvResolver interface {
	LookupSRV(ctx context.Context, service, proto, name string) (string, []*net.SRV, error)
}

// newResolver renvoie le résolveur système, ou un résolveur Go qui interroge
// directement dnsServer (UDP puis TCP selon la taille de la réponse).
func newResolver(dnsServer string, timeout time.Duration) srvResolver {
	if dnsServer == "" {
		return net.DefaultResolver
	}
	addr := dnsServer
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, addr)
		},
	}
}

// splitHostPortOptional accepte « hôte », « hôte:port », « [ipv6] » et « [ipv6]:port ».
func splitHostPortOptional(s string) (string, int, error) {
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil || p <= 0 || p > 65535 {
			return "", 0, fmt.Errorf("port invalide dans %q", s)
		}
		return strings.TrimSuffix(host, "."), p, nil
	}
	host := strings.TrimSuffix(strings.Trim(s, "[]"), ".")
	if host == "" {
		return "", 0, fmt.Errorf("serveur invalide %q", s)
	}
	return host, 0, nil
}

// handshakeTimeout explique un délai dépassé alors que la connexion TCP est
// ouverte.
func handshakeTimeout(what string, d time.Duration, err error) error {
	return fmt.Errorf("connexion TCP ouverte mais négociation %s non terminée en %s (vérification du certificat lente, CRL ou OCSP injoignable ?) : réessayer, ou augmenter --dial-timeout : %w", what, d, err)
}

// explainTLSError ajoute une piste de correction aux erreurs TLS les plus courantes.
func explainTLSError(err error, serverName string) error {
	var (
		unknownCA x509.UnknownAuthorityError
		hostErr   x509.HostnameError
		invalid   x509.CertificateInvalidError
		verifyErr *tls.CertificateVerificationError
	)
	switch {
	case errors.As(err, &unknownCA):
		return fmt.Errorf("%w (CA inconnue : fournir la CA racine de la PKI interne avec --ca-file)", err)
	case errors.As(err, &hostErr):
		return fmt.Errorf("%w (le certificat ne couvre pas %q : utiliser le FQDN du DC ou --tls-server-name)", err, serverName)
	case errors.As(err, &invalid):
		return fmt.Errorf("%w (certificat du DC invalide ou expiré)", err)
	case errors.As(err, &verifyErr):
		return fmt.Errorf("%w (vérification du certificat du DC impossible)", err)
	}
	return err
}

// isTLSTrustError indique une CA non reconnue : l'erreur se reproduira sur tous
// les DC (contrairement à un nom de certificat incorrect, propre à chaque DC).
func isTLSTrustError(err error) bool {
	var unknownCA x509.UnknownAuthorityError
	return errors.As(err, &unknownCA)
}

// captureVerification renvoie une copie de cfg dont la vérification du
// certificat est faite dans VerifyConnection, avec exactement les mêmes règles
// que crypto/tls (racines, intermédiaires présentés, nom attendu, EKU serveur),
// et une fonction qui restitue l'erreur x509 d'origine.
func captureVerification(cfg *tls.Config) (*tls.Config, func() error) {
	if cfg.InsecureSkipVerify {
		return cfg, func() error { return nil }
	}
	var verr error
	c := cfg.Clone()
	c.InsecureSkipVerify = true // #nosec G402 -- la vérification complète est faite dans VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			verr = errors.New("le DC n'a présenté aucun certificat")
			return verr
		}
		vo := x509.VerifyOptions{
			DNSName:       cfg.ServerName,
			Roots:         cfg.RootCAs,
			Intermediates: x509.NewCertPool(),
		}
		for _, ic := range cs.PeerCertificates[1:] {
			vo.Intermediates.AddCert(ic)
		}
		_, verr = cs.PeerCertificates[0].Verify(vo)
		return verr
	}
	return c, func() error { return verr }
}
