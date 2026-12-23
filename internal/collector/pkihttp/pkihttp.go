// internal/collector/pkihttp/pkihttp.go
//
// Sonde des points HTTP de la PKI (source http_pki) : CDP, AIA et OCSP.
//
// En environnement isolé, les postes ne joignent ni Internet ni, souvent,
// l'annuaire pour vérifier une révocation hors du domaine : ils suivent les
// URL inscrites dans les certificats. Une CRL HTTP périmée, un AIA qui sert
// un autre certificat ou un répondeur OCSP dont le certificat de signature a
// expiré font échouer l'ouverture de session par carte à puce, le 802.1X ou
// le TLS interne, sans que l'annuaire n'en montre rien.
//
// URL sondées :
//
//   - extensions CDP, AIA et OCSP des certificats d'autorité de l'annuaire
//     (le certificat d'une autorité subordonnée porte les URL de sa racine,
//     hors ligne en général) ;
//   - emplacements CRLPublicationURLs et CACertPublicationURLs du registre de
//     chaque autorité d'entreprise marqués « inclure dans les certificats
//     émis » (drapeaux 0x2 et, pour l'OCSP, 0x20), variables %1…%11
//     remplacées comme le fait certsvc.
//
// Seules les URL http:// et https:// sont sondées (ldap:// est déjà couvert
// par la source ldap_cdp, file:// n'est pas joignable par les clients).
//
// Lecture seule : requêtes GET sans authentification ni proxy, au plus trois
// redirections, corps limité à 32 Mio. Pour l'OCSP, la requête porte sur un
// numéro de série fictif (RFC 6960 §A.1, méthode GET) : un répondeur
// Microsoft renvoie un statut « inconnu » signé, ce qui suffit à vérifier
// la signature et le certificat de signature.
package pkihttp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha1" //nolint:gosec // empreinte affichée par Windows
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/adham-baomar/rempart/internal/model"
)

// Timeout borne chaque requête ; MaxBody la taille lue d'une réponse.
const (
	Timeout     = 10 * time.Second
	MaxBody     = 32 << 20
	parallelism = 8
)

// Drapeaux des emplacements de publication (certsrv.h).
const (
	csurlAddToCertCDP  = 0x02
	csurlAddToCertOCSP = 0x20
)

// Options règle la sonde.
type Options struct {
	// Client remplace le client HTTP (tests) ; nil : client direct sans proxy.
	Client *http.Client
}

// target est une URL à sonder.
type target struct {
	kind, url, ca, origin string
	issuer                *x509.Certificate
	issuerSHA1            string
	delta                 bool
}

// Collect sonde les points HTTP de la PKI décrite par pki. Elle renvoie les
// points sondés et les CRL lues par HTTP.
func Collect(ctx context.Context, opt Options, pki *model.ADCS) ([]model.PKIEndpoint, []model.CRL, []string, error) {
	if pki == nil {
		return nil, nil, nil, errors.New("configuration AD CS absente")
	}
	client := opt.Client
	if client == nil {
		client = defaultClient()
	}
	cands := candidates(pki)
	targets, warnings := buildTargets(pki, cands)

	eps := make([]model.PKIEndpoint, len(targets))
	crls := make([]*model.CRL, len(targets))
	sem := make(chan struct{}, parallelism)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			eps[i], crls[i] = probe(ctx, client, t, cands)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, nil, warnings, err
	}
	var out []model.CRL
	for _, c := range crls {
		if c != nil {
			out = append(out, *c)
		}
	}
	return eps, out, warnings, nil
}

func defaultClient() *http.Client {
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			Proxy:                 nil, // réseau interne : jamais de proxy
			DialContext:           (&net.Dialer{Timeout: Timeout}).DialContext,
			TLSHandshakeTimeout:   Timeout,
			ResponseHeaderTimeout: Timeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("plus de 3 redirections")
			}
			return nil
		},
	}
}

// caCert est un certificat d'autorité de l'annuaire, décodé.
type caCert struct {
	x    *x509.Certificate
	sha1 string
}

func candidates(pki *model.ADCS) []model.Certificate {
	var out []model.Certificate
	for _, es := range pki.EnrollmentServices {
		out = append(out, es.Certificates...)
	}
	for _, list := range [][]model.CAObject{pki.RootCAs, pki.AIACAs} {
		for _, ca := range list {
			out = append(out, ca.Certificates...)
		}
	}
	if pki.NTAuth != nil {
		out = append(out, pki.NTAuth.Certificates...)
	}
	return out
}

func decode(certs []model.Certificate) []caCert {
	seen := map[string]bool{}
	var out []caCert
	for _, c := range certs {
		if len(c.Raw) == 0 || seen[c.SHA1] {
			continue
		}
		seen[c.SHA1] = true
		if x, err := x509.ParseCertificate(c.Raw); err == nil {
			out = append(out, caCert{x: x, sha1: c.SHA1})
		}
	}
	return out
}

// issuerOf renvoie le certificat d'autorité qui a signé x (nil si inconnu).
func issuerOf(x *x509.Certificate, cas []caCert) *caCert {
	for i := range cas {
		p := &cas[i]
		if bytes.Equal(p.x.RawSubject, x.RawIssuer) && x.CheckSignatureFrom(p.x) == nil {
			return p
		}
	}
	return nil
}

func commonName(x *x509.Certificate) string {
	if x.Subject.CommonName != "" {
		return x.Subject.CommonName
	}
	return x.Subject.String()
}

func isHTTP(u string) bool {
	l := strings.ToLower(u)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// buildTargets dresse la liste des URL à sonder, sans doublon.
func buildTargets(pki *model.ADCS, certs []model.Certificate) ([]target, []string) {
	cas := decode(certs)
	var out []target
	var warnings []string
	seen := map[string]bool{}
	add := func(t target) {
		if !isHTTP(t.url) {
			return
		}
		key := t.kind + "|" + strings.ToLower(t.url)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, t)
	}

	// 1. Extensions des certificats d'autorité : URL de leur émetteur.
	for _, c := range cas {
		if bytes.Equal(c.x.RawSubject, c.x.RawIssuer) {
			continue // racine autosignée : pas d'URL de révocation utile
		}
		p := issuerOf(c.x, cas)
		t := target{ca: c.x.Issuer.CommonName, origin: "certificat de " + commonName(c.x)}
		if p != nil {
			t.issuer, t.issuerSHA1, t.ca = p.x, p.sha1, commonName(p.x)
		}
		for _, u := range c.x.CRLDistributionPoints {
			t.kind, t.url = model.PKIEndpointCDP, u
			add(t)
		}
		for _, u := range c.x.IssuingCertificateURL {
			t.kind, t.url = model.PKIEndpointAIA, u
			add(t)
		}
		for _, u := range c.x.OCSPServer {
			t.kind, t.url = model.PKIEndpointOCSP, u
			add(t)
		}
	}

	// 2. Emplacements du registre des autorités d'entreprise : URL inscrites
	// dans les certificats qu'elles émettent.
	for _, es := range pki.EnrollmentServices {
		reg := es.Registry
		if reg == nil || reg.Error != "" || len(es.Certificates) == 0 {
			continue
		}
		name := es.CAName
		if name == "" {
			name = es.Name
		}
		var own *caCert
		for i := range cas {
			if cas[i].sha1 == es.Certificates[0].SHA1 {
				own = &cas[i]
			}
		}
		if own == nil {
			warnings = append(warnings, fmt.Sprintf("autorité %s : certificat illisible, URL du registre ignorées", name))
			continue
		}
		v := vars{
			serverDNS: es.DNSHostName, caName: name, configDN: configDN(es.DN),
			suffix: keySuffix(name, pki.CRLs),
		}
		base := target{ca: name, origin: "registre de " + name, issuer: own.x, issuerSHA1: own.sha1}
		for _, entry := range reg.CRLPublicationURLs {
			flags, tmpl, ok := splitEntry(entry)
			if !ok || flags&csurlAddToCertCDP == 0 {
				continue
			}
			t := base
			t.kind, t.url = model.PKIEndpointCDP, v.expand(tmpl, false)
			add(t)
			// %9 : la même URL avec « + » désigne la CRL delta.
			if strings.Contains(tmpl, "%9") && reg.CRLDeltaPeriodUnits > 0 {
				t.url, t.delta = v.expand(tmpl, true), true
				add(t)
			}
		}
		for _, entry := range reg.CACertPublicationURLs {
			flags, tmpl, ok := splitEntry(entry)
			if !ok {
				continue
			}
			t := base
			t.url = v.expand(tmpl, false)
			if flags&csurlAddToCertCDP != 0 {
				t.kind = model.PKIEndpointAIA
				add(t)
			}
			if flags&csurlAddToCertOCSP != 0 {
				t.kind = model.PKIEndpointOCSP
				add(t)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ca != out[j].ca {
			return out[i].ca < out[j].ca
		}
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].url < out[j].url
	})
	return out, warnings
}

// splitEntry sépare « drapeaux:URL ».
func splitEntry(entry string) (int, string, bool) {
	f, u, ok := strings.Cut(strings.TrimSpace(entry), ":")
	if !ok {
		return 0, "", false
	}
	n, err := strconv.Atoi(strings.TrimSpace(f))
	if err != nil {
		return 0, "", false
	}
	return n, strings.TrimSpace(u), true
}

// vars : valeurs des variables des emplacements de publication.
type vars struct {
	serverDNS, caName, configDN, suffix string
}

var varPattern = regexp.MustCompile(`%(1[01]|[1-9])`)

// expand remplace %1…%11 :
//
//	%1 nom DNS du serveur, %2 nom court, %3 nom de l'autorité, %4 suffixe du
//	certificat, %6 conteneur de configuration, %7 nom de l'autorité tronqué,
//	%8 suffixe de la CRL, %9 « + » pour la CRL delta, %10 et %11 classes
//	d'objet des URL LDAP.
//
// %4 et %8 valent « (n) » pour la n-ième clé : déduits des noms des points
// de distribution de l'annuaire (la clé la plus récente).
func (v vars) expand(tmpl string, delta bool) string {
	short, _, _ := strings.Cut(v.serverDNS, ".")
	out := varPattern.ReplaceAllStringFunc(tmpl, func(m string) string {
		switch m {
		case "%1":
			return v.serverDNS
		case "%2":
			return short
		case "%3", "%7":
			return v.caName
		case "%4", "%8":
			return v.suffix
		case "%6":
			return v.configDN
		case "%9":
			if delta {
				return "+"
			}
			return ""
		case "%10":
			return "?certificateRevocationList?base?objectClass=cRLDistributionPoint"
		case "%11":
			return "?cACertificate?base?objectClass=certificationAuthority"
		}
		return m
	})
	return strings.ReplaceAll(out, " ", "%20")
}

// configDN extrait la partition de configuration du DN d'une autorité.
func configDN(dn string) string {
	if i := strings.Index(strings.ToLower(dn), "cn=configuration,"); i >= 0 {
		return dn[i:]
	}
	return ""
}

var suffixPattern = regexp.MustCompile(`^\((\d+)\)$`)

// keySuffix renvoie « (n) » pour la clé la plus récente de l'autorité, d'après
// les points de distribution de l'annuaire, ou "".
func keySuffix(caName string, crls []model.CRL) string {
	best := 0
	for _, c := range crls {
		if c.URL != "" || !strings.HasPrefix(strings.ToLower(c.Name), strings.ToLower(caName)) {
			continue
		}
		m := suffixPattern.FindStringSubmatch(c.Name[len(caName):])
		if m == nil {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > best {
			best = n
		}
	}
	if best == 0 {
		return ""
	}
	return fmt.Sprintf("(%d)", best)
}

// probe sonde une URL.
func probe(ctx context.Context, client *http.Client, t target, cands []model.Certificate) (model.PKIEndpoint, *model.CRL) {
	ep := model.PKIEndpoint{Kind: t.kind, URL: t.url, CA: t.ca, Origin: t.origin, IssuerCertSHA1: t.issuerSHA1, Delta: t.delta}
	get := t.url
	if t.kind == model.PKIEndpointOCSP {
		if t.issuer == nil {
			ep.Error = "certificat de l'autorité inconnu : requête OCSP impossible"
			return ep, nil
		}
		req, err := ocspRequest(t.issuer)
		if err != nil {
			ep.Error = err.Error()
			return ep, nil
		}
		get = strings.TrimSuffix(t.url, "/") + "/" + url.PathEscape(base64.StdEncoding.EncodeToString(req))
	}
	body, status, err := fetch(ctx, client, get)
	ep.Status = status
	if err != nil {
		ep.Error = err.Error()
		return ep, nil
	}
	ep.Reachable = true
	if status != http.StatusOK {
		ep.Error = fmt.Sprintf("réponse HTTP %d", status)
		return ep, nil
	}
	switch t.kind {
	case model.PKIEndpointCDP:
		kind := model.CRLKindBase
		if t.delta {
			kind = model.CRLKindDelta
		}
		c := model.ParseCRL(body, kind, cands)
		c.URL, c.Name, c.Host = t.url, t.ca, hostOf(t.url)
		switch {
		case c.ParseError != "":
			ep.ContentError = "CRL illisible : " + c.ParseError
		case c.IssuerCertSHA1 == "":
			ep.ContentError = "signature de la CRL non vérifiée par un certificat d'autorité de l'annuaire"
		}
		ep.CRLNumber = c.Number
		return ep, &c
	case model.PKIEndpointAIA:
		ep.ContentSHA1, ep.ContentError = aiaContent(body)
	case model.PKIEndpointOCSP:
		ocspContent(&ep, body, t.issuer)
	}
	return ep, nil
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Hostname()
	}
	return ""
}

func fetch(ctx context.Context, client *http.Client, raw string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "rempart")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, simplify(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, resp.StatusCode, simplify(err)
	}
	if len(body) > MaxBody {
		return nil, resp.StatusCode, fmt.Errorf("réponse de plus de %d octets", MaxBody)
	}
	return body, resp.StatusCode, nil
}

// simplify retire l'URL répétée par net/http dans les erreurs.
func simplify(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// aiaContent décode le certificat servi par un point AIA (DER, ou PEM).
func aiaContent(body []byte) (string, string) {
	der := body
	if b, _ := pem.Decode(body); b != nil && b.Type == "CERTIFICATE" {
		der = b.Bytes
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		return "", "certificat illisible : " + err.Error()
	}
	sum := sha1.Sum(x.Raw) //nolint:gosec
	return strings.ToUpper(hex.EncodeToString(sum[:])), ""
}

// ocspRequest construit une requête OCSP pour un numéro de série fictif.
func ocspRequest(issuer *x509.Certificate) ([]byte, error) {
	dummy := &x509.Certificate{SerialNumber: big.NewInt(1)}
	return ocsp.CreateRequest(dummy, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
}

// ocspContent interprète une réponse OCSP.
func ocspContent(ep *model.PKIEndpoint, body []byte, issuer *x509.Certificate) {
	resp, err := ocsp.ParseResponse(body, issuer)
	var re ocsp.ResponseError
	switch {
	case errors.As(err, &re):
		ep.OCSPStatus = ocspStatus(re.Status)
		ep.ContentError = "réponse OCSP « " + ep.OCSPStatus + " »"
		return
	case err != nil:
		ep.ContentError = "réponse OCSP invalide : " + err.Error()
		// Signature refusée : identifier le signataire, sans vérification,
		// pour dire qui a signé à la place de l'autorité.
		if loose, lerr := ocsp.ParseResponse(body, nil); lerr == nil {
			ep.OCSPStatus = "successful"
			if c := loose.Certificate; c != nil {
				sum := sha1.Sum(c.Raw) //nolint:gosec
				ep.SignerSubject, ep.SignerSHA1 = c.Subject.String(), strings.ToUpper(hex.EncodeToString(sum[:]))
				ep.SignerNotAfter = c.NotAfter.UTC()
				ep.ContentError = fmt.Sprintf("réponse signée par %s, certificat émis par %s et non par l'autorité %s (RFC 6960 §4.2.2.2 : signataire = autorité ou répondeur qu'elle a désigné)",
					c.Subject.String(), c.Issuer.String(), issuer.Subject.String())
			} else {
				ep.ContentError = fmt.Sprintf("réponse sans certificat de signature joint et non signée par la clé de l'autorité %s", issuer.Subject.String())
			}
		}
		return
	}
	ep.OCSPStatus, ep.ResponseVerified = "successful", true
	signer := resp.Certificate
	if signer == nil {
		signer = issuer
	}
	sum := sha1.Sum(signer.Raw) //nolint:gosec
	ep.SignerSubject, ep.SignerSHA1 = signer.Subject.String(), strings.ToUpper(hex.EncodeToString(sum[:]))
	ep.SignerNotAfter = signer.NotAfter.UTC()
}

func ocspStatus(s ocsp.ResponseStatus) string {
	switch s {
	case ocsp.Malformed:
		return "malformed"
	case ocsp.InternalError:
		return "internalError"
	case ocsp.TryLater:
		return "tryLater"
	case ocsp.SignatureRequired:
		return "sigRequired"
	case ocsp.Unauthorized:
		return "unauthorized"
	}
	return fmt.Sprintf("statut %d", int(s))
}
