// internal/collector/ldap/conn_test.go
//
// Tests de la connexion LDAP sans contrôleur de domaine : un faux serveur LDAP
// minimal (encodage BER) répond aux recherches et à StartTLS, et une PKI de test
// générée à la volée permet de valider la vérification des certificats.
package ldap

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// ---------------------------------------------------------------- faux serveur

const (
	appSearchRequest   = 3
	appSearchEntry     = 4
	appSearchDone      = 5
	appUnbindRequest   = 2
	appExtendedRequest = 23
	appExtendedResp    = 24
	appSearchReference = 19
	oidStartTLS        = "1.3.6.1.4.1.1466.20037"
	oidWhoAmI          = "1.3.6.1.4.1.4203.1.11.3"
	appBindRequest     = 0
	appBindResponse    = 1
	adBadCredsDiag     = "80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 52e, v4563"
)

type fakeEntry struct {
	dn    string
	attrs map[string][]string
}

type fakeServer struct {
	t        *testing.T
	ln       net.Listener
	tlsCfg   *tls.Config // pour StartTLS
	entries  []fakeEntry
	referral string
	hang     bool // lit les requêtes de recherche sans jamais répondre
	// Bind simple accepté (vide = aucun bind accepté) et identité renvoyée par Who am I?.
	user, password, identity string
	// searchFn, s'il est défini, remplace entries/referral : il reçoit la base et
	// les contrôles de la requête, et renvoie les entrées et les contrôles de réponse.
	searchFn func(base string, controls []goldap.Control) ([]fakeEntry, []goldap.Control)
	// handler, s'il est défini, prime sur searchFn et reçoit la requête complète.
	handler func(req fakeRequest) ([]fakeEntry, []goldap.Control)
	// noSuchObject, s'il renvoie vrai pour une base, fait répondre noSuchObject (32).
	noSuchObject func(base string) bool
	// fail, s'il renvoie vrai pour une base, fait répondre insufficientAccessRights (50).
	fail     func(base string) bool
	mu       sync.Mutex
	requests []fakeRequest // requêtes de recherche reçues (pour les assertions)
	wg       sync.WaitGroup
}

type fakeRequest struct {
	base     string
	filter   string
	attrs    []string
	controls []goldap.Control
}

func newFakeServer(t *testing.T, ln net.Listener) *fakeServer {
	t.Helper()
	s := &fakeServer{t: t, ln: ln}
	t.Cleanup(func() { _ = ln.Close(); s.wg.Wait() })
	s.wg.Add(1)
	go s.accept()
	return s
}

func (s *fakeServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *fakeServer) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() { defer s.wg.Done(); s.serve(c) }()
	}
}

func envelope(id int64, op *ber.Packet) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	p.AppendChild(op)
	return p
}

func ldapResult(tag ber.Tag, code int) *ber.Packet { return ldapResultDiag(tag, code, "") }

func ldapResultDiag(tag ber.Tag, code int, diag string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Result")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, diag, "diagnostic"))
	return op
}

func (s *fakeServer) serve(c net.Conn) {
	defer c.Close()
	bound := false
	for {
		p, err := ber.ReadPacket(c)
		if err != nil {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case appUnbindRequest:
			return
		case appBindRequest:
			name := string(op.Children[1].Data.Bytes())
			pass := string(op.Children[2].Data.Bytes())
			if s.user != "" && name == s.user && pass == s.password {
				bound = true
				_, _ = c.Write(envelope(id, ldapResult(appBindResponse, 0)).Bytes())
			} else {
				bound = false
				_, _ = c.Write(envelope(id, ldapResultDiag(appBindResponse, 49, adBadCredsDiag)).Bytes())
			}
			continue
		case appExtendedRequest:
			oid := string(op.Children[0].Data.Bytes())
			if oid == oidWhoAmI {
				resp := ldapResult(appExtendedResp, 0)
				if bound {
					resp.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, s.identity, "responseValue"))
				}
				_, _ = c.Write(envelope(id, resp).Bytes())
				continue
			}
			if oid != oidStartTLS || s.tlsCfg == nil {
				_, _ = c.Write(envelope(id, ldapResult(appExtendedResp, 2)).Bytes())
				continue
			}
			if _, err := c.Write(envelope(id, ldapResult(appExtendedResp, 0)).Bytes()); err != nil {
				return
			}
			tc := tls.Server(c, s.tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			c = tc
		case appSearchRequest:
			if s.hang {
				continue
			}
			req := fakeRequest{base: string(op.Children[0].Data.Bytes())}
			req.filter, _ = goldap.DecompileFilter(op.Children[6])
			for _, a := range op.Children[7].Children {
				req.attrs = append(req.attrs, string(a.Data.Bytes()))
			}
			if len(p.Children) > 2 {
				for _, cp := range p.Children[2].Children {
					if ctrl, err := goldap.DecodeControl(cp); err == nil {
						req.controls = append(req.controls, ctrl)
					}
				}
			}
			s.mu.Lock()
			s.requests = append(s.requests, req)
			s.mu.Unlock()

			if s.noSuchObject != nil && s.noSuchObject(req.base) {
				if _, err := c.Write(envelope(id, ldapResult(appSearchDone, 32)).Bytes()); err != nil {
					return
				}
				continue
			}
			if s.fail != nil && s.fail(req.base) {
				if _, err := c.Write(envelope(id, ldapResult(appSearchDone, 50)).Bytes()); err != nil {
					return
				}
				continue
			}

			entries, referral := s.entries, s.referral
			var doneControls []goldap.Control
			if s.handler != nil {
				entries, doneControls = s.handler(req)
				referral = ""
			} else if s.searchFn != nil {
				entries, doneControls = s.searchFn(req.base, req.controls)
				referral = ""
			}
			for _, e := range entries {
				eop := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appSearchEntry, nil, "Entry")
				eop.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.dn, "dn"))
				attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attrs")
				for name, vals := range e.attrs {
					a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attr")
					a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
					set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
					for _, v := range vals {
						set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "val"))
					}
					a.AppendChild(set)
					attrs.AppendChild(a)
				}
				eop.AppendChild(attrs)
				if _, err := c.Write(envelope(id, eop).Bytes()); err != nil {
					return
				}
			}
			if referral != "" {
				rop := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appSearchReference, nil, "Ref")
				rop.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, referral, "uri"))
				if _, err := c.Write(envelope(id, rop).Bytes()); err != nil {
					return
				}
			}
			if len(doneControls) > 0 {
				done := envelope(id, ldapResult(appSearchDone, 0))
				ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
				for _, ctrl := range doneControls {
					ctrls.AppendChild(ctrl.Encode())
				}
				done.AppendChild(ctrls)
				if _, err := c.Write(done.Bytes()); err != nil {
					return
				}
				continue
			}
			if _, err := c.Write(envelope(id, ldapResult(appSearchDone, 0)).Bytes()); err != nil {
				return
			}
		}
	}
}

// ---------------------------------------------------------------- PKI de test

type testPKI struct {
	caPEMPath string
	server    tls.Certificate
}

// newTestPKI crée une CA et un certificat serveur valable pour dc01.corp.test et 127.0.0.1.
func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Rempart Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "dc01.corp.test"},
		DNSNames:     []string{"dc01.corp.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return testPKI{
		caPEMPath: path,
		server:    tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey},
	}
}

// ---------------------------------------------------------------- utilitaires

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

func baseOptions(port int, tr Transport) Options {
	return Options{
		Server:         "127.0.0.1:" + strconv.Itoa(port),
		Transport:      tr,
		DialTimeout:    3 * time.Second,
		RequestTimeout: 3 * time.Second,
		Logger:         quietLogger(),
	}
}

func searchAll() *goldap.SearchRequest {
	return goldap.NewSearchRequest("DC=corp,DC=test", goldap.ScopeWholeSubtree, goldap.NeverDerefAliases,
		0, 0, false, "(objectClass=*)", []string{"cn"}, nil)
}

// ---------------------------------------------------------------- tests

func TestParseTransport(t *testing.T) {
	for in, want := range map[string]Transport{"": TransportLDAPS, "LDAPS": TransportLDAPS, "starttls": TransportStartTLS, " ldap ": TransportLDAP} {
		got, err := ParseTransport(in)
		if err != nil || got != want {
			t.Errorf("ParseTransport(%q) = %q, %v ; attendu %q", in, got, err, want)
		}
	}
	if _, err := ParseTransport("ldapx"); err == nil {
		t.Error("ParseTransport(ldapx) devrait échouer")
	}
}

func TestOptionsValidation(t *testing.T) {
	if _, err := Discover(context.Background(), Options{Logger: quietLogger()}); err == nil {
		t.Error("ni domaine ni serveur : une erreur était attendue")
	}
	if _, err := Discover(context.Background(), Options{Server: "dc01", Port: 70000}); err == nil {
		t.Error("port hors bornes : une erreur était attendue")
	}
}

func TestDiscoverExplicit(t *testing.T) {
	cases := []struct {
		server string
		tr     Transport
		port   int
		want   Target
	}{
		{"dc01.corp.test", TransportLDAPS, 0, Target{"dc01.corp.test", 636, "explicit"}},
		{"dc01.corp.test.", TransportStartTLS, 0, Target{"dc01.corp.test", 389, "explicit"}},
		{"dc01.corp.test:3269", TransportLDAPS, 0, Target{"dc01.corp.test", 3269, "explicit"}},
		{"10.0.0.10", TransportLDAP, 1389, Target{"10.0.0.10", 1389, "explicit"}},
		{"[fd00::10]:636", TransportLDAPS, 0, Target{"fd00::10", 636, "explicit"}},
	}
	for _, c := range cases {
		got, err := Discover(context.Background(), Options{Server: c.server, Transport: c.tr, Port: c.port, Logger: quietLogger()})
		if err != nil || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s : %+v, %v ; attendu %+v", c.server, got, err, c.want)
		}
	}
}

type fakeResolver map[string][]*net.SRV

func (f fakeResolver) LookupSRV(_ context.Context, service, proto, name string) (string, []*net.SRV, error) {
	key := "_" + service + "._" + proto + "." + name
	srvs, ok := f[key]
	if !ok {
		return "", nil, &net.DNSError{Err: "no such host", Name: key, IsNotFound: true}
	}
	return key, srvs, nil
}

func TestDiscoverSRV(t *testing.T) {
	res := fakeResolver{
		"_ldap._tcp.Paris._sites.dc._msdcs.corp.test": {{Target: "DC02.corp.test.", Port: 389}},
		"_ldap._tcp.dc._msdcs.corp.test": {
			{Target: "dc01.corp.test.", Port: 389},
			{Target: "dc02.corp.test.", Port: 389}, // doublon du site
			{Target: ".", Port: 0},                 // « service absent »
			{Target: "dc03.corp.test.", Port: 389},
		},
	}
	opts := Options{Domain: "corp.test", Site: "Paris", Logger: quietLogger(), resolver: res}
	got, err := Discover(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{
		{"dc02.corp.test", 636, "srv-site"},
		{"dc01.corp.test", 636, "srv-domain"},
		{"dc03.corp.test", 636, "srv-domain"},
	}
	if len(got) != len(want) {
		t.Fatalf("cibles = %+v ; attendu %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("cible %d = %+v ; attendu %+v", i, got[i], want[i])
		}
	}

	// Site inconnu : repli sur le domaine.
	opts.Site = "Lyon"
	got, err = Discover(context.Background(), opts)
	if err != nil || len(got) != 3 || got[0].Source != "srv-domain" {
		t.Errorf("repli sur le domaine : %+v, %v", got, err)
	}

	// Limite du nombre de candidats.
	opts.MaxCandidates = 2
	if got, _ = Discover(context.Background(), opts); len(got) != 2 {
		t.Errorf("MaxCandidates=2 : %d cibles", len(got))
	}

	// Domaine inconnu.
	if _, err := Discover(context.Background(), Options{Domain: "absent.test", Logger: quietLogger(), resolver: res}); err == nil {
		t.Error("domaine inconnu : une erreur était attendue")
	}
}

func TestDialPlainSearch(t *testing.T) {
	srv := newFakeServer(t, listenLocal(t))
	srv.entries = []fakeEntry{
		{dn: "CN=Alice,DC=corp,DC=test", attrs: map[string][]string{"cn": {"Alice"}}},
		{dn: "CN=Bob,DC=corp,DC=test", attrs: map[string][]string{"cn": {"Bob"}}},
	}
	srv.referral = "ldap://DomainDnsZones.corp.test/DC=DomainDnsZones,DC=corp,DC=test"

	conn, err := Dial(context.Background(), baseOptions(srv.port(), TransportLDAP))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	res, err := conn.Search(context.Background(), searchAll())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 2 || res.Entries[1].GetAttributeValue("cn") != "Bob" {
		t.Fatalf("entrées inattendues : %+v", res.Entries)
	}
	if len(res.Referrals) != 1 || !strings.Contains(res.Referrals[0], "DomainDnsZones") {
		t.Fatalf("références inattendues : %v", res.Referrals)
	}
	info := conn.Info()
	if info.Transport != TransportLDAP || info.TLSVersion != "" || info.CandidatesTry != 1 {
		t.Errorf("info inattendue : %+v", info)
	}

	// Arrêt anticipé par le rappel.
	n := 0
	sr, err := conn.SearchStream(context.Background(), searchAll(), func(*goldap.Entry) error {
		n++
		return ErrStopSearch
	})
	if err != nil || n != 1 || sr.Entries != 1 {
		t.Errorf("arrêt anticipé : n=%d, %+v, %v", n, sr, err)
	}

	// Erreur du rappel propagée.
	boom := errors.New("boom")
	if _, err := conn.SearchStream(context.Background(), searchAll(), func(*goldap.Entry) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("erreur du rappel non propagée : %v", err)
	}

	if err := conn.Close(); err != nil {
		t.Errorf("Close : %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Errorf("second Close : %v", err)
	}
}

func TestSearchCancellation(t *testing.T) {
	srv := newFakeServer(t, listenLocal(t))
	srv.hang = true

	conn, err := Dial(context.Background(), baseOptions(srv.port(), TransportLDAP))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err = conn.Search(ctx, searchAll())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("erreur = %v ; attendu context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("l'annulation n'a pas interrompu la recherche")
	}

	// Délai de requête dépassé.
	conn.requestTimeout = 150 * time.Millisecond
	if _, err := conn.Search(context.Background(), searchAll()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("erreur = %v ; attendu DeadlineExceeded", err)
	}
}

func TestDialFallbackToNextDC(t *testing.T) {
	srv := newFakeServer(t, listenLocal(t))
	// Premier DC : 127.0.0.2 sur le même port, où rien n'écoute (refus ou délai
	// selon l'OS) ; second DC : le faux serveur sur 127.0.0.1.
	res := fakeResolver{"_ldap._tcp.dc._msdcs.corp.test": {
		{Target: "127.0.0.2.", Port: 389},
		{Target: "127.0.0.1.", Port: 389},
	}}
	opts := Options{Domain: "corp.test", Transport: TransportLDAP, Port: srv.port(), Logger: quietLogger(),
		resolver: res, DialTimeout: time.Second, RequestTimeout: time.Second}
	conn, err := Dial(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	info := conn.Info()
	if info.CandidatesTry != 2 || info.Target.Host != "127.0.0.1" || info.Target.Source != "srv-domain" {
		t.Errorf("repli inattendu : %+v", info)
	}

	// Tous les DC injoignables : erreur agrégée.
	opts.resolver = fakeResolver{"_ldap._tcp.dc._msdcs.corp.test": {{Target: "127.0.0.2.", Port: 389}}}
	if _, err := Dial(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "aucun contrôleur") {
		t.Fatalf("échec attendu, obtenu : %v", err)
	}
}

func TestDialLDAPS(t *testing.T) {
	pki := newTestPKI(t)
	ln := tls.NewListener(listenLocal(t), &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS12})
	srv := newFakeServer(t, ln)
	srv.entries = []fakeEntry{{dn: "CN=Alice,DC=corp,DC=test", attrs: map[string][]string{"cn": {"Alice"}}}}

	// 1. CA inconnue : erreur explicite avec la piste --ca-file.
	_, err := Dial(context.Background(), baseOptions(srv.port(), TransportLDAPS))
	if err == nil || !strings.Contains(err.Error(), "--ca-file") {
		t.Fatalf("CA inconnue : erreur attendue avec indice --ca-file, obtenu : %v", err)
	}

	// 2. CA fournie : succès, informations TLS renseignées.
	opts := baseOptions(srv.port(), TransportLDAPS)
	opts.TLS.CAFile = pki.caPEMPath
	conn, err := Dial(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	info := conn.Info()
	if !info.TLSVerified || info.TLSVersion == "" || len(info.CertSHA256) != 64 || !strings.Contains(info.CertSubject, "dc01.corp.test") {
		t.Errorf("informations TLS incomplètes : %+v", info)
	}
	if res, err := conn.Search(context.Background(), searchAll()); err != nil || len(res.Entries) != 1 {
		t.Errorf("recherche LDAPS : %v, %v", res, err)
	}
	conn.Close()

	// 3. Nom attendu incorrect : erreur explicite avec la piste --tls-server-name.
	opts.TLS.ServerName = "dc99.corp.test"
	if _, err := Dial(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "--tls-server-name") {
		t.Fatalf("nom incorrect : erreur attendue avec indice --tls-server-name, obtenu : %v", err)
	}

	// 4. Vérification désactivée : succès mais TLSVerified=false.
	opts = baseOptions(srv.port(), TransportLDAPS)
	opts.TLS.InsecureSkipVerify = true
	conn, err = Dial(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if conn.Info().TLSVerified {
		t.Error("TLSVerified devrait être faux sans vérification")
	}
	conn.Close()
}

func TestDialStartTLS(t *testing.T) {
	pki := newTestPKI(t)
	srv := newFakeServer(t, listenLocal(t))
	srv.tlsCfg = &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS12}
	srv.entries = []fakeEntry{{dn: "CN=Bob,DC=corp,DC=test", attrs: map[string][]string{"cn": {"Bob"}}}}

	// CA inconnue : l'erreur x509 typée est conservée malgré go-ldap.
	_, err := Dial(context.Background(), baseOptions(srv.port(), TransportStartTLS))
	if err == nil || !strings.Contains(err.Error(), "--ca-file") {
		t.Fatalf("CA inconnue : erreur attendue avec indice --ca-file, obtenu : %v", err)
	}

	opts := baseOptions(srv.port(), TransportStartTLS)
	opts.TLS.CAFile = pki.caPEMPath
	conn, err := Dial(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	info := conn.Info()
	if info.Transport != TransportStartTLS || !info.TLSVerified || info.TLSVersion == "" {
		t.Errorf("informations StartTLS : %+v", info)
	}
	res, err := conn.Search(context.Background(), searchAll())
	if err != nil || len(res.Entries) != 1 || res.Entries[0].GetAttributeValue("cn") != "Bob" {
		t.Fatalf("recherche après StartTLS : %+v, %v", res, err)
	}
}

func TestCAFileErrors(t *testing.T) {
	if _, err := (TLSOptions{CAFile: filepath.Join(t.TempDir(), "absent.pem")}).build(); err == nil {
		t.Error("fichier absent : une erreur était attendue")
	}
	bad := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(bad, []byte("pas un certificat"), 0o600)
	if _, err := (TLSOptions{CAFile: bad}).build(); err == nil {
		t.Error("PEM invalide : une erreur était attendue")
	}
}

func TestNewResolverAddsPort(t *testing.T) {
	r, ok := newResolver("192.0.2.53", time.Second).(*net.Resolver)
	if !ok || !r.PreferGo || r.Dial == nil {
		t.Fatalf("résolveur personnalisé attendu, obtenu %T", r)
	}
	if newResolver("", time.Second) != net.DefaultResolver {
		t.Error("sans serveur DNS, le résolveur système est attendu")
	}
}
