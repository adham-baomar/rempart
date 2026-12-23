// internal/collector/adcsweb/adcsweb.go
//
// Sonde des points d'inscription web AD CS (ESC8, source http_ca).
//
// Points sondés, déduits de l'annuaire :
//
//   - inscription web de chaque autorité d'entreprise :
//     http://<dNSHostName>/certsrv/ et https://<dNSHostName>/certsrv/ ;
//   - services d'inscription de certificats (CES) annoncés par l'attribut
//     msPKI-Enrollment-Servers des autorités (« priorité, authentification,
//     renouvellement seul, URL », séparés par des sauts de ligne).
//
// Pour chacun :
//
//  1. requête GET sans authentification, sans suivre les redirections : code
//     de réponse et schémas proposés (WWW-Authenticate). Aucun identifiant
//     n'est envoyé. En HTTP, un 401 qui propose NTLM ou Negotiate signifie
//     qu'une authentification NTLM relayée (coercition d'un DC par
//     PetitPotam, PrinterBug…) obtient un certificat au nom de la victime :
//     ESC8 ;
//  2. en HTTPS, le certificat du serveur est vérifié (racines du système,
//     nom d'hôte). S'il est valide, que le serveur propose Negotiate et qu'un
//     Authenticator est fourni (Windows, --auth sspi), deux requêtes
//     authentifiées par Kerberos sont faites, chacune sur une nouvelle
//     connexion : la première avec la liaison de canal
//     (tls-server-end-point, RFC 5929), la seconde sans. Si les deux sont
//     acceptées, la protection étendue (EPA) n'est pas exigée et un relais
//     NTLM vers ce point reste possible ; si seule la première l'est, elle
//     est exigée. Le jeton n'est jamais envoyé à un serveur dont le
//     certificat n'est pas valide, ni en HTTP.
//
// Lecture seule : uniquement des requêtes GET sur la page d'accueil.
package adcsweb

import (
	"context"
	"crypto"
	"crypto/sha256"
	_ "crypto/sha512" // SHA-384 et SHA-512 pour CertificateHash
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

// Timeout borne chaque requête.
const Timeout = 10 * time.Second

// Authenticator produit un jeton Kerberos (GSS-API, RFC 4121) pour le SPN
// donné, avec la session courante. cb : structure SEC_CHANNEL_BINDINGS à
// lier au jeton, ou nil pour un jeton sans liaison de canal.
type Authenticator interface {
	Token(spn string, cb []byte) ([]byte, error)
}

// Options règle la sonde.
type Options struct {
	// Auth : nil, pas de test de l'EPA (EPA unknown).
	Auth Authenticator
	// Roots : racines de confiance pour vérifier les certificats (nil :
	// racines du système).
	Roots *x509.CertPool
	// Transport : transport HTTP de base (tests) ; nil : transport par défaut.
	Transport func(insecure bool) *http.Transport
	Timeout   time.Duration
}

// Endpoints renvoie les points à sonder, sans doublon.
func Endpoints(es []model.EnrollmentService) []model.WebEnrollmentEndpoint {
	var out []model.WebEnrollmentEndpoint
	seen := map[string]bool{}
	add := func(e model.WebEnrollmentEndpoint) {
		k := strings.ToLower(e.URL)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, e)
	}
	for _, e := range es {
		name := e.CAName
		if name == "" {
			name = e.Name
		}
		if host := strings.TrimSpace(e.DNSHostName); host != "" {
			for _, scheme := range []string{"http", "https"} {
				add(model.WebEnrollmentEndpoint{URL: scheme + "://" + host + "/certsrv/", Kind: model.WebEnrollmentCertsrv,
					CAName: name, Host: host, HTTPS: scheme == "https"})
			}
		}
		for _, v := range e.EnrollmentServers {
			auth, raw, ok := ParseEnrollmentServer(v)
			if !ok {
				continue
			}
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
				continue
			}
			add(model.WebEnrollmentEndpoint{URL: raw, Kind: model.WebEnrollmentCES, CAName: name, Host: u.Hostname(),
				HTTPS: u.Scheme == "https", CESAuth: auth})
		}
	}
	return out
}

// ParseEnrollmentServer lit une valeur de msPKI-Enrollment-Servers :
// « priorité\nauthentification\nrenouvellement seul\nURL » ([MS-CAESO]).
// L'authentification est un masque : 1 anonyme, 2 Kerberos, 4 nom
// d'utilisateur et mot de passe, 8 certificat client.
func ParseEnrollmentServer(v string) (auth, rawURL string, ok bool) {
	parts := strings.Split(strings.ReplaceAll(strings.TrimSpace(v), "\r\n", "\n"), "\n")
	if len(parts) < 4 {
		return "", "", false
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(parts[1]), 10, 32)
	if err != nil {
		return "", "", false
	}
	var names []string
	for _, f := range []struct {
		bit  uint64
		name string
	}{{1, "anonyme"}, {2, "Kerberos"}, {4, "nom d'utilisateur et mot de passe"}, {8, "certificat client"}} {
		if flags&f.bit != 0 {
			names = append(names, f.name)
		}
	}
	if len(names) == 0 {
		names = []string{fmt.Sprintf("0x%x", flags)}
	}
	return strings.Join(names, ", "), strings.TrimSpace(parts[3]), true
}

// Collect sonde chaque point. Un point injoignable est noté (Reachable
// faux, Error) ; seule l'annulation renvoie une erreur.
func Collect(ctx context.Context, opts Options, es []model.EnrollmentService) ([]model.WebEnrollmentEndpoint, []string, error) {
	eps := Endpoints(es)
	var warnings []string
	for i := range eps {
		if err := ctx.Err(); err != nil {
			return nil, warnings, err
		}
		probe(ctx, opts, &eps[i])
		if ctx.Err() != nil {
			return nil, warnings, ctx.Err()
		}
		if eps[i].HTTPS && eps[i].EPA == model.EPAUnknown && eps[i].Reachable && eps[i].Status == http.StatusUnauthorized && opts.Auth != nil {
			warnings = append(warnings, fmt.Sprintf("%s : protection étendue (EPA) non déterminée : %s", eps[i].URL, eps[i].EPADetail))
		}
	}
	if eps == nil {
		eps = []model.WebEnrollmentEndpoint{}
	}
	return eps, warnings, nil
}

func (o Options) client(insecure bool) *http.Client {
	var tr *http.Transport
	if o.Transport != nil {
		tr = o.Transport(insecure)
	} else {
		tr = &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: o.timeout()}).DialContext,
			TLSHandshakeTimeout: o.timeout(), ResponseHeaderTimeout: o.timeout()}
	}
	// Une connexion par requête : l'authentification HTTP de Windows est
	// liée à la connexion.
	tr.DisableKeepAlives = true
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	// La sonde sans authentification lit des en-têtes : le certificat est
	// vérifié à part (verifyCert) et aucun jeton n'est envoyé s'il est invalide.
	tr.TLSClientConfig.InsecureSkipVerify = insecure //nolint:gosec
	if !insecure && o.Roots != nil {
		tr.TLSClientConfig.RootCAs = o.Roots
	}
	return &http.Client{Transport: tr, Timeout: o.timeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return Timeout
}

// do envoie un GET et renvoie la réponse (corps lu et fermé, 64 Kio au plus).
func do(ctx context.Context, c *http.Client, rawURL, authz string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "rempart (audit en lecture seule)")
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return resp, nil
}

// probe sonde un point et remplit e.
func probe(ctx context.Context, opts Options, e *model.WebEnrollmentEndpoint) {
	e.EPA = model.EPANA
	if e.HTTPS {
		e.EPA = model.EPAUnknown
	}
	resp, err := do(ctx, opts.client(true), e.URL, "")
	if err != nil {
		e.Error = shortError(err)
		if e.HTTPS {
			e.EPADetail = "point injoignable"
		}
		return
	}
	e.Reachable, e.Status = true, resp.StatusCode
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		e.Location = resp.Header.Get("Location")
	}
	e.AuthSchemes = authSchemes(resp.Header.Values("WWW-Authenticate"))
	if !e.HTTPS {
		return
	}
	var leaf *x509.Certificate
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf = resp.TLS.PeerCertificates[0]
		if err := verifyCert(resp.TLS.PeerCertificates, e.Host, opts.Roots); err != nil {
			e.TLSError = err.Error()
		} else {
			e.TLSVerified = true
		}
	}
	switch {
	case resp.StatusCode != http.StatusUnauthorized:
		e.EPADetail = fmt.Sprintf("le point ne demande pas d'authentification Windows (HTTP %d)", resp.StatusCode)
	case !offers(e.AuthSchemes, "negotiate"):
		e.EPADetail = "Negotiate non proposé : test Kerberos impossible"
	case opts.Auth == nil:
		e.EPADetail = "test non fait (collecte hors Windows ou sans --auth sspi)"
	case !e.TLSVerified || leaf == nil:
		e.EPADetail = "test non fait : certificat du serveur non vérifié (aucun jeton n'est envoyé)"
	default:
		e.EPA, e.EPADetail = testEPA(ctx, opts, e, leaf)
	}
}

// testEPA compare une requête avec liaison de canal et une sans.
func testEPA(ctx context.Context, opts Options, e *model.WebEnrollmentEndpoint, leaf *x509.Certificate) (string, string) {
	spn := "HTTP/" + e.Host
	attempt := func(cb []byte) (int, error) {
		tok, err := opts.Auth.Token(spn, cb)
		if err != nil {
			return 0, fmt.Errorf("jeton Kerberos pour %s : %w", spn, err)
		}
		resp, err := do(ctx, opts.client(false), e.URL, "Negotiate "+base64.StdEncoding.EncodeToString(SPNEGOInit(tok)))
		if err != nil {
			return 0, errors.New(shortError(err))
		}
		return resp.StatusCode, nil
	}
	hash := CertificateHash(leaf)
	with, err := attempt(ChannelBindings(append([]byte("tls-server-end-point:"), hash...)))
	if err != nil {
		return model.EPAUnknown, err.Error()
	}
	if with == http.StatusUnauthorized || with >= 500 {
		return model.EPAUnknown, fmt.Sprintf("authentification Kerberos refusée même avec la liaison de canal (HTTP %d) : compte non autorisé ou SPN %s absent", with, spn)
	}
	without, err := attempt(nil)
	if err != nil {
		return model.EPAUnknown, err.Error()
	}
	switch {
	case without == http.StatusUnauthorized:
		return model.EPARequired, fmt.Sprintf("requête sans liaison de canal refusée (HTTP %d), acceptée avec (HTTP %d)", without, with)
	case without == with:
		return model.EPANotRequired, fmt.Sprintf("requête sans liaison de canal acceptée (HTTP %d)", without)
	}
	return model.EPAUnknown, fmt.Sprintf("réponses différentes avec (HTTP %d) et sans (HTTP %d) liaison de canal", with, without)
}

// verifyCert vérifie la chaîne et le nom d'hôte.
func verifyCert(chain []*x509.Certificate, host string, roots *x509.CertPool) error {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
	if err != nil {
		return fmt.Errorf("certificat non vérifié : %v", err)
	}
	return nil
}

// authSchemes extrait le nom des schémas d'authentification proposés.
func authSchemes(values []string) []string {
	var out []string
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			f := strings.Fields(strings.TrimSpace(part))
			if len(f) == 0 || strings.Contains(f[0], "=") {
				continue // paramètre d'un schéma (realm="…")
			}
			out = append(out, f[0])
		}
	}
	return out
}

func offers(schemes []string, name string) bool {
	for _, s := range schemes {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// OffersNTLM : NTLM proposé directement ou par Negotiate (repli NTLM).
func OffersNTLM(schemes []string) bool {
	return offers(schemes, "ntlm") || offers(schemes, "negotiate")
}

func shortError(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "délai dépassé"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return err.Error()
}

// CertificateHash calcule le hachage du certificat pour tls-server-end-point
// (RFC 5929 §4.1) : l'algorithme de signature du certificat, SHA-256 pour MD5
// et SHA-1.
func CertificateHash(cert *x509.Certificate) []byte {
	var h crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		h = crypto.SHA384
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		h = crypto.SHA512
	default:
		sum := sha256.Sum256(cert.Raw)
		return sum[:]
	}
	hh := h.New()
	hh.Write(cert.Raw)
	return hh.Sum(nil)
}

// ChannelBindings construit une structure SEC_CHANNEL_BINDINGS (8 DWORD puis
// les données d'application) pour une liaison TLS : seuls la longueur et le
// décalage des données d'application sont renseignés.
func ChannelBindings(appData []byte) []byte {
	const header = 32
	buf := make([]byte, header+len(appData))
	binary.LittleEndian.PutUint32(buf[24:], uint32(len(appData)))
	binary.LittleEndian.PutUint32(buf[28:], header)
	copy(buf[header:], appData)
	return buf
}
