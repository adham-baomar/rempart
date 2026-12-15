// internal/collector/ldap/auth_test.go
//
// Tests de l'authentification : bind simple sur le faux serveur (conn_test.go),
// choix de la méthode, messages d'erreur AD, et briques Kerberos vérifiables sans
// KDC (channel binding, AP-REQ déchiffré avec la clé de session, jetons Wrap).
package ldap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5" //nolint:gosec
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

func TestParseAuthMethod(t *testing.T) {
	for in, want := range map[string]AuthMethod{"": AuthAuto, "AUTO": AuthAuto, "simple": AuthSimple, "NTLM": AuthNTLM, " kerberos ": AuthKerberos, "sspi": AuthSSPI} {
		if got, err := ParseAuthMethod(in); err != nil || got != want {
			t.Errorf("ParseAuthMethod(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseAuthMethod("digest"); err == nil {
		t.Error("digest devrait être refusé")
	}
}

func TestResolveAuthMethod(t *testing.T) {
	t.Setenv("KRB5CCNAME", "")
	cases := []struct {
		name string
		cred Credentials
		host string
		goos string
		want AuthMethod
		err  bool
	}{
		{"hash → ntlm", Credentials{Username: "audit", NTHash: strings.Repeat("a", 32)}, "dc01.corp.test", "linux", AuthNTLM, false},
		{"keytab → kerberos", Credentials{Username: "audit", Keytab: "/k"}, "dc01.corp.test", "linux", AuthKerberos, false},
		{"mdp + FQDN → kerberos", Credentials{Username: "audit", Password: "x"}, "dc01.corp.test", "linux", AuthKerberos, false},
		{"mdp + IP → ntlm", Credentials{Username: "audit", Password: "x"}, "10.0.0.10", "linux", AuthNTLM, false},
		{"rien sous Windows → sspi", Credentials{}, "dc01.corp.test", "windows", AuthSSPI, false},
		{"rien sous Linux → erreur", Credentials{}, "dc01.corp.test", "linux", "", true},
		{"sspi sous Linux → erreur", Credentials{Method: AuthSSPI}, "dc01.corp.test", "linux", "", true},
		{"explicite conservé", Credentials{Method: AuthSimple, Username: "a", Password: "b"}, "10.0.0.10", "linux", AuthSimple, false},
	}
	for _, c := range cases {
		got, err := resolveAuthMethod(c.cred, c.host, c.goos)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("%s : %q, %v", c.name, got, err)
		}
	}
	t.Setenv("KRB5CCNAME", "FILE:/tmp/krb5cc_test")
	if got, _ := resolveAuthMethod(Credentials{}, "dc01.corp.test", "linux"); got != AuthKerberos {
		t.Errorf("KRB5CCNAME défini : %q, attendu kerberos", got)
	}
}

func TestSimpleBindRefusedOnPlainLDAP(t *testing.T) {
	srv := newFakeServer(t, listenLocal(t))
	srv.user, srv.password, srv.identity = "audit@corp.test", "S3cret!", `u:CORP\audit`
	conn, err := Dial(context.Background(), baseOptions(srv.port(), TransportLDAP))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = conn.Bind(context.Background(), Credentials{Method: AuthSimple, Username: "audit@corp.test", Password: "S3cret!"})
	if err == nil || !strings.Contains(err.Error(), "en clair") {
		t.Fatalf("bind simple en clair : refus attendu, obtenu %v", err)
	}
}

func newLDAPSFakeServer(t *testing.T) (*fakeServer, Options) {
	t.Helper()
	pki := newTestPKI(t)
	ln := tls.NewListener(listenLocal(t), &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS12})
	srv := newFakeServer(t, ln)
	opts := baseOptions(srv.port(), TransportLDAPS)
	opts.TLS.CAFile = pki.caPEMPath
	return srv, opts
}

func TestSimpleBindLDAPS(t *testing.T) {
	srv, opts := newLDAPSFakeServer(t)
	srv.user, srv.password, srv.identity = `CORP\audit`, "S3cret!", `u:CORP\audit`

	conn, err := Dial(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Compte nu + domaine → « CORP\audit ».
	info, err := conn.Bind(context.Background(), Credentials{Method: AuthSimple, Username: "audit", Domain: "CORP", Password: "S3cret!"})
	if err != nil {
		t.Fatal(err)
	}
	if info.Method != AuthSimple || info.Identity != `u:CORP\audit` || !info.Encrypted || info.ChannelBinding {
		t.Errorf("BindInfo inattendu : %+v", info)
	}

	// Mauvais mot de passe : code AD 52e traduit.
	_, err = conn.Bind(context.Background(), Credentials{Method: AuthSimple, Username: `CORP\audit`, Password: "faux"})
	if err == nil || !strings.Contains(err.Error(), "identifiants invalides") {
		t.Fatalf("mauvais mot de passe : %v", err)
	}

	// Mot de passe vide : refusé avant tout envoi (sinon bind anonyme « réussi »).
	if _, err = conn.Bind(context.Background(), Credentials{Method: AuthSimple, Username: "audit"}); err == nil {
		t.Fatal("mot de passe vide : erreur attendue")
	}
}

func TestBindRejectsAnonymousResult(t *testing.T) {
	srv, opts := newLDAPSFakeServer(t)
	srv.user, srv.password, srv.identity = "audit@corp.test", "S3cret!", "" // Who am I? vide
	conn, err := Dial(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = conn.Bind(context.Background(), Credentials{Method: AuthSimple, Username: "audit@corp.test", Password: "S3cret!"})
	if err == nil || !strings.Contains(err.Error(), "anonyme") {
		t.Fatalf("session anonyme non détectée : %v", err)
	}
}

func TestSplitDomainUser(t *testing.T) {
	cases := map[string][2]string{
		`CORP\audit`:        {"CORP", "audit"},
		"audit@corp.test":   {"corp.test", "audit"},
		"audit":             {"DEF", "audit"},
		" CORP\\svc.audit ": {"CORP", "svc.audit"},
	}
	for in, want := range cases {
		d, u := splitDomainUser(in, "DEF")
		if d != want[0] || u != want[1] {
			t.Errorf("splitDomainUser(%q) = %q, %q", in, d, u)
		}
	}
}

func TestNTLMValidation(t *testing.T) {
	c := &Conn{}
	if err := c.bindNTLM(Credentials{Username: "audit", NTHash: "1234"}); err == nil || !strings.Contains(err.Error(), "32 caractères") {
		t.Errorf("hash court : %v", err)
	}
	if err := c.bindNTLM(Credentials{Username: "audit"}); err == nil {
		t.Error("sans secret : erreur attendue")
	}
	if err := c.bindNTLM(Credentials{Password: "x"}); err == nil {
		t.Error("sans compte : erreur attendue")
	}
}

func TestExplainBindError(t *testing.T) {
	adErr := func(code uint16, diag string) error {
		return &goldap.Error{ResultCode: code, Err: errors.New(diag)}
	}
	cases := []struct {
		method AuthMethod
		err    error
		want   string
	}{
		{AuthSimple, adErr(49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v4563"), "verrouillé"},
		{AuthSimple, adErr(49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 532, v4563"), "expiré"},
		{AuthNTLM, adErr(49, "80090346: LdapErr: DSID-0C090590, comment: AcceptSecurityContext error, data 80090346, v4f7c"), "--auth kerberos"},
		{AuthNTLM, adErr(goldap.LDAPResultStrongAuthRequired, "00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking"), "signature LDAP"},
		{AuthKerberos, errors.New("KRB Error: (37) KRB_AP_ERR_SKEW Clock skew too great"), "horloge"},
		{AuthKerberos, errors.New("KRB Error: (24) KDC_ERR_PREAUTH_FAILED"), "mot de passe"},
	}
	for _, c := range cases {
		if got := explainBindError(c.method, c.err); !strings.Contains(got.Error(), c.want) {
			t.Errorf("%v → %q ; attendu « %s »", c.err, got, c.want)
		}
	}
	// L'erreur d'origine reste accessible.
	var le *goldap.Error
	if !errors.As(explainBindError(AuthSimple, adErr(49, "data 52e")), &le) || le.ResultCode != 49 {
		t.Error("l'erreur LDAP d'origine doit rester accessible")
	}
}

func TestKerberosPrincipal(t *testing.T) {
	cases := []struct {
		cred        Credentials
		user, realm string
		err         bool
	}{
		{Credentials{Username: "audit@corp.test"}, "audit", "CORP.TEST", false},
		{Credentials{Username: "audit", Domain: "corp.test"}, "audit", "CORP.TEST", false},
		{Credentials{Username: `CORP\audit`}, "", "", true},
		{Credentials{Username: "audit", Domain: "CORP"}, "", "", true},
		{Credentials{}, "", "", true},
	}
	for _, c := range cases {
		u, r, err := kerberosPrincipal(c.cred)
		if (err != nil) != c.err || u != c.user || r != c.realm {
			t.Errorf("%+v → %q %q %v", c.cred, u, r, err)
		}
	}
}

func TestCCacheFilePath(t *testing.T) {
	for in, want := range map[string]string{
		"FILE:/tmp/krb5cc_1000": "/tmp/krb5cc_1000",
		"/tmp/krb5cc_1000":      "/tmp/krb5cc_1000",
		`C:\Users\a\krb5cc`:     `C:\Users\a\krb5cc`,
	} {
		if got, err := ccacheFilePath(in); err != nil || got != want {
			t.Errorf("ccacheFilePath(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"KEYRING:persistent:1000", "KCM:1000"} {
		if _, err := ccacheFilePath(in); err == nil {
			t.Errorf("%s devrait être refusé", in)
		}
	}
}

func TestMinimalKrb5Config(t *testing.T) {
	cfg, err := minimalKrb5Config("corp.test", "dc01.corp.test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LibDefaults.DefaultRealm != "CORP.TEST" {
		t.Errorf("royaume = %q", cfg.LibDefaults.DefaultRealm)
	}
	_, kdcs, err := cfg.GetKDCs("CORP.TEST", true)
	if err != nil || len(kdcs) != 1 || kdcs[1] != "dc01.corp.test:88" {
		t.Errorf("KDC = %v, %v", kdcs, err)
	}
	if r := cfg.ResolveRealm("dc01.corp.test"); r != "CORP.TEST" {
		t.Errorf("domain_realm : %q", r)
	}
	if _, err := minimalKrb5Config("corp.test", "dc01:99999"); err == nil {
		t.Error("port invalide : erreur attendue")
	}
}

func selfSignedCert(t *testing.T, curve elliptic.Curve, alg x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(curve, rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "dc"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: alg}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert
}

func TestTLSServerEndPoint(t *testing.T) {
	c256 := selfSignedCert(t, elliptic.P256(), x509.ECDSAWithSHA256)
	got, err := tlsServerEndPoint(c256)
	sum := sha256.Sum256(c256.Raw)
	if err != nil || !bytes.Equal(got, append([]byte("tls-server-end-point:"), sum[:]...)) {
		t.Errorf("SHA-256 : %x, %v", got, err)
	}
	c384 := selfSignedCert(t, elliptic.P384(), x509.ECDSAWithSHA384)
	got, err = tlsServerEndPoint(c384)
	sum384 := sha512.Sum384(c384.Raw)
	if err != nil || !bytes.Equal(got, append([]byte("tls-server-end-point:"), sum384[:]...)) {
		t.Errorf("SHA-384 : %x, %v", got, err)
	}
}

func TestGSSChannelBindingsHash(t *testing.T) {
	app := []byte("tls-server-end-point:abc")
	// Construction indépendante de gss_channel_bindings_struct (RFC 2744 / RFC 4121 §4.1.1.2).
	var buf bytes.Buffer
	for _, v := range []uint32{0, 0, 0, 0, uint32(len(app))} {
		_ = binary.Write(&buf, binary.LittleEndian, v)
	}
	buf.Write(app)
	want := md5.Sum(buf.Bytes()) //nolint:gosec
	if got := gssChannelBindingsHash(app); got != want {
		t.Errorf("hash = %x ; attendu %x", got, want)
	}

	ck := gssAuthenticatorChecksum(app, gssFlags)
	if len(ck) != 24 || binary.LittleEndian.Uint32(ck[0:4]) != 16 || !bytes.Equal(ck[4:20], want[:]) ||
		binary.LittleEndian.Uint32(ck[20:24]) != gssFlags {
		t.Errorf("checksum GSS incorrect : %x", ck)
	}
	if zero := gssAuthenticatorChecksum(nil, gssFlags); !bytes.Equal(zero[4:20], make([]byte, 16)) {
		t.Error("sans channel binding, Bnd doit être nul")
	}
}

func aesKey(t *testing.T) types.EncryptionKey {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return types.EncryptionKey{KeyType: etypeID.AES256_CTS_HMAC_SHA1_96, KeyValue: k}
}

func TestBuildAPReqToken(t *testing.T) {
	creds := credentials.New("audit", "CORP.TEST")
	sessionKey := aesKey(t)
	tkt := messages.Ticket{
		TktVNO:  5,
		Realm:   "CORP.TEST",
		SName:   types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "ldap/dc01.corp.test"),
		EncPart: types.EncryptedData{EType: etypeID.AES256_CTS_HMAC_SHA1_96, KVNO: 3, Cipher: []byte{1, 2, 3, 4}},
	}
	cb := []byte("tls-server-end-point:0123456789")

	raw, err := buildAPReqToken(creds, tkt, sessionKey, cb)
	if err != nil {
		t.Fatal(err)
	}
	var tok spnego.KRB5Token
	if err := tok.Unmarshal(raw); err != nil {
		t.Fatalf("jeton GSS illisible : %v", err)
	}
	if !tok.IsAPReq() {
		t.Fatal("AP-REQ attendu")
	}
	if !types.IsFlagSet(&tok.APReq.APOptions, flags.APOptionMutualRequired) {
		t.Error("mutual-required absent des options AP")
	}
	plain, err := crypto.DecryptEncPart(tok.APReq.EncryptedAuthenticator, sessionKey, keyusage.AP_REQ_AUTHENTICATOR)
	if err != nil {
		t.Fatalf("authentificateur indéchiffrable avec la clé de session : %v", err)
	}
	var auth types.Authenticator
	if err := auth.Unmarshal(plain); err != nil {
		t.Fatal(err)
	}
	if auth.CRealm != "CORP.TEST" || auth.CName.PrincipalNameString() != "audit" {
		t.Errorf("client = %s@%s", auth.CName.PrincipalNameString(), auth.CRealm)
	}
	wantBnd := gssChannelBindingsHash(cb)
	if auth.Cksum.CksumType != chksumtype.GSSAPI || !bytes.Equal(auth.Cksum.Checksum[4:20], wantBnd[:]) {
		t.Errorf("checksum GSS : type %d, %x", auth.Cksum.CksumType, auth.Cksum.Checksum)
	}
}

func TestNegotiateSaslAuth(t *testing.T) {
	subkey := aesKey(t)
	// Jeton du DC, au format envoyé par AD : en-tête (RRC = EC), somme de contrôle
	// puis charge utile (couches proposées 0x07, 64 Kio), émis par l'acceptor avec sous-clé.
	in := adWrapToken(t, subkey, 0x01|0x04, []byte{0x07, 0x01, 0x00, 0x00})
	g := &krbGSSAPIClient{sessionKey: aesKey(t), subkey: subkey}
	out, err := g.NegotiateSaslAuth(in, "")
	if err != nil {
		t.Fatal(err)
	}
	var reply gssapi.WrapToken
	if err := reply.Unmarshal(out, false); err != nil {
		t.Fatal(err)
	}
	if ok, err := reply.Verify(subkey, keyusage.GSSAPI_INITIATOR_SEAL); !ok || err != nil {
		t.Fatalf("réponse non vérifiable avec la sous-clé : %v", err)
	}
	if !bytes.Equal(reply.Payload, []byte{0, 0, 0, 0}) || reply.Flags&0x01 != 0 {
		t.Errorf("réponse inattendue : flags=%#x payload=%x", reply.Flags, reply.Payload)
	}

	// Jeton altéré : rejeté.
	tampered := append([]byte(nil), in...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := g.NegotiateSaslAuth(tampered, ""); err == nil {
		t.Error("jeton altéré accepté")
	}
	// Jeton non émis par l'acceptor : rejeté.
	if _, err := g.NegotiateSaslAuth(adWrapToken(t, subkey, 0x04, []byte{1, 0, 0, 0}), ""); err == nil {
		t.Error("jeton sans le drapeau SentByAcceptor accepté")
	}
}

// adWrapToken produit un jeton Wrap signé (non scellé) avec la disposition d'AD :
// en-tête 16 octets, EC octets de somme de contrôle, puis la charge utile (RRC = EC).
func adWrapToken(t *testing.T, key types.EncryptionKey, flagsByte byte, payload []byte) []byte {
	t.Helper()
	wt := &gssapi.WrapToken{Flags: flagsByte, EC: 12, SndSeqNum: 0, Payload: payload}
	if err := wt.SetCheckSum(key, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
		t.Fatal(err)
	}
	std, err := wt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	hdr := append([]byte(nil), std[:16]...)
	binary.BigEndian.PutUint16(hdr[6:8], wt.EC)
	out := append(hdr, wt.CheckSum...)
	return append(out, payload...)
}

func TestExplainBindErrorAccountRestriction(t *testing.T) {
	err := explainBindError(AuthNTLM, goldap.NewError(49, errors.New("AcceptSecurityContext error, data 52f, v4f7c")))
	if !strings.Contains(err.Error(), "Protected Users") || !strings.Contains(err.Error(), "--auth kerberos") {
		t.Fatalf("message : %v", err)
	}
}

func TestExplainKerberosPolicy(t *testing.T) {
	err := explainKerberosError(errors.New("KRB Error: (12) KDC_ERR_POLICY KDC policy rejects request"))
	if !strings.Contains(err.Error(), "--auth sspi") {
		t.Fatalf("message : %v", err)
	}
}
