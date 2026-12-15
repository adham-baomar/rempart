// internal/collector/ldap/auth_kerberos.go
//
// Bind SASL/GSSAPI Kerberos multiplateforme (gokrb5), avec channel binding TLS.
//
// Pourquoi un client GSSAPI maison plutôt que celui de go-ldap/gssapi ?
// Celui-ci construit l'authentificateur Kerberos avec un champ « Bnd » nul : il
// est refusé par un DC configuré avec LdapEnforceChannelBinding=2 (« Always »),
// réglage recommandé par l'ANSSI et Microsoft. Ici, sur LDAPS/StartTLS, on place
// dans la somme de contrôle GSS (RFC 4121 §4.1.1) le MD5 de la structure
// gss_channel_bindings (RFC 2744) contenant « tls-server-end-point:<hash du
// certificat du DC> » (RFC 5929 §4).
//
// Déroulé SASL GSSAPI (RFC 4752 §3.1), piloté par go-ldap :
//  1. InitSecContext(nil)    → AP-REQ                    → DC : saslBindInProgress + AP-REP
//  2. InitSecContext(AP-REP) → sous-clé de l'acceptor    → DC : jeton Wrap (couches proposées)
//  3. NegotiateSaslAuth      → « aucune couche » (TLS fait le chiffrement) → DC : succès
package ldap

import (
	"crypto/md5" //nolint:gosec // MD5 imposé par RFC 4121 pour le champ Bnd, sans usage cryptographique ici
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"os"
	"strconv"
	"strings"

	ldapgssapi "github.com/go-ldap/ldap/v3/gssapi"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	krbclient "github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Drapeaux GSS demandés : authentification mutuelle + intégrité/confidentialité
// (mêmes valeurs que Windows ; aucune couche SASL n'est retenue au final).
const gssFlags = uint32(gssapi.ContextFlagMutual | gssapi.ContextFlagInteg | gssapi.ContextFlagConf)

// bindKerberos authentifie par GSSAPI ; renvoie vrai si le channel binding a été envoyé.
func (c *Conn) bindKerberos(cred Credentials) (bool, error) {
	spn := cred.SPN
	if spn == "" {
		host := c.info.Target.Host
		if net.ParseIP(host) != nil {
			return false, fmt.Errorf("Kerberos a besoin du FQDN du DC pour construire le SPN ldap/<fqdn> : se connecter avec --server <fqdn> (connecté à %s) ou préciser --spn", host)
		}
		spn = "ldap/" + host
	}

	kc, err := c.newKerberosClient(cred)
	if err != nil {
		return false, err
	}
	defer kc.Destroy()

	var cb []byte
	if st, ok := c.c.TLSConnectionState(); ok && len(st.PeerCertificates) > 0 {
		appData, err := tlsServerEndPoint(st.PeerCertificates[0])
		if err != nil {
			c.log.Warn("channel binding impossible, bind sans channel binding", "erreur", err)
		} else {
			cb = appData
		}
	}

	gc := &krbGSSAPIClient{cl: kc, channelBinding: cb}
	if err := c.c.GSSAPIBind(gc, spn, ""); err != nil {
		return false, err
	}
	return cb != nil, nil
}

// newKerberosClient obtient un TGT selon la source d'identifiants disponible.
func (c *Conn) newKerberosClient(cred Credentials) (*krbclient.Client, error) {
	settings := []func(*krbclient.Settings){
		// AD ne gère pas le blindage FAST tel que gokrb5 le propose par défaut.
		krbclient.DisablePAFXFAST(true),
	}

	// 1. Cache de tickets (kinit préalable) : pas de secret manipulé par rempart.
	ccPath := cred.CCache
	if ccPath == "" && cred.Password == "" && cred.Keytab == "" {
		ccPath = os.Getenv("KRB5CCNAME")
	}
	if ccPath != "" {
		path, err := ccacheFilePath(ccPath)
		if err != nil {
			return nil, err
		}
		cc, err := credentials.LoadCCache(path)
		if err != nil {
			return nil, fmt.Errorf("lecture du cache Kerberos %s : %w", path, err)
		}
		realm := cc.DefaultPrincipal.Realm
		cfg, err := c.krb5Config(cred, realm)
		if err != nil {
			return nil, err
		}
		kc, err := krbclient.NewFromCCache(cc, cfg, settings...)
		if err != nil {
			return nil, fmt.Errorf("cache Kerberos %s inutilisable (ticket expiré ? relancer kinit) : %w", path, err)
		}
		return kc, nil
	}

	// 2. Keytab ou mot de passe.
	user, realm, err := kerberosPrincipal(cred)
	if err != nil {
		return nil, err
	}
	cfg, err := c.krb5Config(cred, realm)
	if err != nil {
		return nil, err
	}
	var kc *krbclient.Client
	switch {
	case cred.Keytab != "":
		kt, err := keytab.Load(cred.Keytab)
		if err != nil {
			return nil, fmt.Errorf("lecture du keytab %s : %w", cred.Keytab, err)
		}
		kc = krbclient.NewWithKeytab(user, realm, kt, cfg, settings...)
	case cred.Password != "":
		kc = krbclient.NewWithPassword(user, realm, cred.Password, cfg, settings...)
	default:
		return nil, errors.New("Kerberos : fournir un cache de tickets (KRB5CCNAME), un keytab ou un mot de passe")
	}
	if err := kc.Login(); err != nil {
		return nil, fmt.Errorf("obtention du TGT pour %s@%s : %w", user, realm, err)
	}
	return kc, nil
}

// kerberosPrincipal déduit le compte et le royaume (en majuscules).
func kerberosPrincipal(cred Credentials) (user, realm string, err error) {
	u := strings.TrimSpace(cred.Username)
	if u == "" {
		return "", "", errors.New("Kerberos : compte obligatoire avec un keytab ou un mot de passe")
	}
	if strings.Contains(u, `\`) {
		return "", "", fmt.Errorf("Kerberos : %q utilise un nom NetBIOS ; utiliser compte@domaine.dns ou --domain <domaine DNS>", u)
	}
	if i := strings.LastIndexByte(u, '@'); i >= 0 {
		user, realm = u[:i], u[i+1:]
	} else {
		user, realm = u, cred.Domain
	}
	if realm == "" || !strings.Contains(realm, ".") {
		return "", "", fmt.Errorf("Kerberos : royaume inconnu ou non DNS (%q) ; préciser --domain corp.example.com", realm)
	}
	return user, strings.ToUpper(realm), nil
}

// ccacheFilePath n'accepte que les caches fichier (seuls lisibles par gokrb5).
func ccacheFilePath(v string) (string, error) {
	switch {
	case strings.HasPrefix(v, "FILE:"):
		return strings.TrimPrefix(v, "FILE:"), nil
	case strings.Contains(v, ":") && !looksLikeWindowsPath(v):
		return "", fmt.Errorf("cache Kerberos %q non pris en charge (seuls les caches fichier le sont) : export KRB5CCNAME=FILE:/tmp/krb5cc_rempart puis kinit", v)
	}
	return v, nil
}

func looksLikeWindowsPath(v string) bool {
	return len(v) >= 3 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')
}

// krb5Config charge le krb5.conf fourni, ou génère une configuration minimale
// pointant le KDC sur le DC connecté : rien à configurer sur le poste d'audit.
func (c *Conn) krb5Config(cred Credentials, realm string) (*config.Config, error) {
	if cred.Krb5Conf != "" {
		cfg, err := config.Load(cred.Krb5Conf)
		if err != nil {
			return nil, fmt.Errorf("lecture de %s : %w", cred.Krb5Conf, err)
		}
		return cfg, nil
	}
	kdc := cred.KDC
	if kdc == "" {
		kdc = c.info.Target.Host
	}
	return minimalKrb5Config(realm, kdc)
}

func minimalKrb5Config(realm, kdc string) (*config.Config, error) {
	realm = strings.ToUpper(strings.TrimSpace(realm))
	if realm == "" {
		return nil, errors.New("royaume Kerberos vide")
	}
	if _, _, err := net.SplitHostPort(kdc); err != nil {
		kdc = net.JoinHostPort(strings.Trim(kdc, "[]"), "88")
	}
	if _, p, _ := net.SplitHostPort(kdc); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("port de KDC invalide dans %q", kdc)
		}
	}
	domain := strings.ToLower(realm)
	const enc = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96 rc4-hmac"
	conf := fmt.Sprintf(`[libdefaults]
  default_realm = %[1]s
  dns_lookup_kdc = false
  dns_lookup_realm = false
  udp_preference_limit = 1
  rdns = false
  default_tkt_enctypes = %[3]s
  default_tgs_enctypes = %[3]s
  permitted_enctypes = %[3]s

[realms]
  %[1]s = {
    kdc = %[2]s
  }

[domain_realm]
  .%[4]s = %[1]s
  %[4]s = %[1]s
`, realm, kdc, enc, domain)
	cfg, err := config.NewFromString(conf)
	if err != nil {
		return nil, fmt.Errorf("configuration Kerberos générée invalide : %w", err)
	}
	return cfg, nil
}

// tlsServerEndPoint calcule les données d'application du channel binding
// « tls-server-end-point » (RFC 5929 §4.1) : hash du certificat du serveur avec
// l'algorithme de sa signature, SHA-256 si celui-ci est MD5 ou SHA-1.
func tlsServerEndPoint(cert *x509.Certificate) ([]byte, error) {
	var h hash.Hash
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h = sha512.New384()
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h = sha512.New()
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS,
		x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		h = sha256.New()
	default:
		return nil, fmt.Errorf("algorithme de signature %s sans hash défini pour tls-server-end-point", cert.SignatureAlgorithm)
	}
	h.Write(cert.Raw)
	return append([]byte("tls-server-end-point:"), h.Sum(nil)...), nil
}

// gssChannelBindingsHash renvoie MD5(gss_channel_bindings_struct) avec adresses
// vides et applicationData fourni (RFC 4121 §4.1.1.2, encodage little-endian).
func gssChannelBindingsHash(appData []byte) [16]byte {
	b := make([]byte, 20+len(appData))
	// initiator_addrtype, initiator_address.length, acceptor_addrtype,
	// acceptor_address.length : tous à 0 (octets 0 à 15).
	binary.LittleEndian.PutUint32(b[16:20], uint32(len(appData)))
	copy(b[20:], appData)
	return md5.Sum(b) //nolint:gosec
}

// gssAuthenticatorChecksum construit le champ checksum (type 0x8003) de l'authentificateur.
func gssAuthenticatorChecksum(channelBinding []byte, gflags uint32) []byte {
	a := make([]byte, 24)
	binary.LittleEndian.PutUint32(a[0:4], 16) // Lgth : taille de Bnd
	if channelBinding != nil {
		sum := gssChannelBindingsHash(channelBinding)
		copy(a[4:20], sum[:])
	}
	binary.LittleEndian.PutUint32(a[20:24], gflags)
	return a
}

// buildAPReqToken construit le jeton GSS initial (OID krb5 + TOK_ID 01 00 + AP-REQ).
func buildAPReqToken(creds *credentials.Credentials, tkt messages.Ticket, sessionKey types.EncryptionKey, channelBinding []byte) ([]byte, error) {
	auth, err := types.NewAuthenticator(creds.Domain(), creds.CName())
	if err != nil {
		return nil, fmt.Errorf("création de l'authentificateur Kerberos : %w", err)
	}
	auth.Cksum = types.Checksum{
		CksumType: chksumtype.GSSAPI,
		Checksum:  gssAuthenticatorChecksum(channelBinding, gssFlags),
	}
	apReq, err := messages.NewAPReq(tkt, sessionKey, auth)
	if err != nil {
		return nil, fmt.Errorf("création de l'AP-REQ : %w", err)
	}
	types.SetFlag(&apReq.APOptions, flags.APOptionMutualRequired)
	apb, err := apReq.Marshal()
	if err != nil {
		return nil, fmt.Errorf("encodage de l'AP-REQ : %w", err)
	}
	// OID() renvoie le type ObjectIdentifier de gofork : on le convertit, sinon
	// encoding/asn1 l'encoderait comme une SEQUENCE d'entiers.
	oid, err := asn1.Marshal(asn1.ObjectIdentifier(gssapi.OIDKRB5.OID()))
	if err != nil {
		return nil, err
	}
	b := append(oid, 0x01, 0x00) // TOK_ID KRB_AP_REQ
	b = append(b, apb...)
	return asn1tools.AddASNAppTag(b, 0), nil
}

// krbGSSAPIClient implémente goldap.GSSAPIClient.
type krbGSSAPIClient struct {
	cl             *krbclient.Client
	channelBinding []byte
	sessionKey     types.EncryptionKey // clé de session du ticket de service
	subkey         types.EncryptionKey // sous-clé choisie par le DC (AP-REP)
}

func (g *krbGSSAPIClient) InitSecContext(target string, token []byte) ([]byte, bool, error) {
	return g.InitSecContextWithOptions(target, token, nil)
}

func (g *krbGSSAPIClient) InitSecContextWithOptions(target string, token []byte, _ []int) ([]byte, bool, error) {
	if token == nil {
		tkt, key, err := g.cl.GetServiceTicket(target)
		if err != nil {
			return nil, false, fmt.Errorf("ticket de service %s : %w", target, err)
		}
		g.sessionKey = key
		out, err := buildAPReqToken(g.cl.Credentials, tkt, key, g.channelBinding)
		if err != nil {
			return nil, false, err
		}
		return out, true, nil
	}

	var resp spnego.KRB5Token
	if err := resp.Unmarshal(token); err != nil {
		return nil, false, fmt.Errorf("réponse GSSAPI du DC illisible : %w", err)
	}
	if resp.IsKRBError() {
		return nil, false, fmt.Errorf("le DC a rejeté l'AP-REQ : %w", resp.KRBError)
	}
	if !resp.IsAPRep() {
		return nil, false, errors.New("réponse GSSAPI inattendue du DC (ni AP-REP ni KRB-ERROR)")
	}
	plain, err := crypto.DecryptEncPart(resp.APRep.EncPart, g.sessionKey, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, false, fmt.Errorf("déchiffrement de l'AP-REP (authentification mutuelle) : %w", err)
	}
	var part messages.EncAPRepPart
	if err := part.Unmarshal(plain); err != nil {
		return nil, false, fmt.Errorf("décodage de l'AP-REP : %w", err)
	}
	g.subkey = part.Subkey
	return []byte{}, false, nil
}

// NegotiateSaslAuth vérifie le jeton Wrap du DC et répond « aucune couche de
// sécurité SASL », la confidentialité étant assurée par TLS.
func (g *krbGSSAPIClient) NegotiateSaslAuth(token []byte, authzid string) ([]byte, error) {
	var wt gssapi.WrapToken
	if err := ldapgssapi.UnmarshalWrapToken(&wt, token, true); err != nil {
		return nil, fmt.Errorf("jeton Wrap du DC illisible : %w", err)
	}
	if wt.Flags&0x01 == 0 {
		return nil, errors.New("jeton Wrap non émis par le DC")
	}
	key := g.sessionKey
	if wt.Flags&0x04 != 0 { // AcceptorSubkey
		if g.subkey.KeyValue == nil {
			return nil, errors.New("le DC signale une sous-clé absente de l'AP-REP")
		}
		key = g.subkey
	}
	if ok, err := wt.Verify(key, keyusage.GSSAPI_ACCEPTOR_SEAL); !ok || err != nil {
		return nil, fmt.Errorf("signature du jeton Wrap du DC invalide : %v", err)
	}
	if len(wt.Payload) != 4 {
		return nil, errors.New("jeton de négociation SASL du DC invalide (4 octets attendus)")
	}
	// Octet 0 : couche choisie, octets 1-3 : taille maximale. On envoie 0/0, comme
	// go-ldap et le client SSPI de Windows : AD l'interprète comme « aucune couche »,
	// ce qui est attendu sur LDAPS/StartTLS où TLS assure intégrité et confidentialité.
	payload := append([]byte{0, 0, 0, 0}, []byte(authzid)...)
	et, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, err
	}
	out := &gssapi.WrapToken{
		Flags:     0x04 & wt.Flags, // AcceptorSubkey si la sous-clé est utilisée
		EC:        uint16(et.GetHMACBitLength() / 8),
		RRC:       0,
		SndSeqNum: 1,
		Payload:   payload,
	}
	if err := out.SetCheckSum(key, keyusage.GSSAPI_INITIATOR_SEAL); err != nil {
		return nil, fmt.Errorf("signature du jeton Wrap : %w", err)
	}
	return out.Marshal()
}

func (g *krbGSSAPIClient) DeleteSecContext() error {
	g.sessionKey, g.subkey = types.EncryptionKey{}, types.EncryptionKey{}
	return nil
}

// explainKerberosError ajoute une piste aux erreurs Kerberos courantes.
func explainKerberosError(err error) error {
	msg := err.Error()
	hints := []struct{ code, hint string }{
		{"KRB_AP_ERR_SKEW", "horloge du poste décalée de plus de 5 minutes par rapport au DC"},
		{"KDC_ERR_PREAUTH_FAILED", "mot de passe ou keytab incorrect"},
		{"KDC_ERR_C_PRINCIPAL_UNKNOWN", "compte inconnu dans ce royaume"},
		{"KDC_ERR_S_PRINCIPAL_UNKNOWN", "SPN inconnu : utiliser le FQDN exact du DC (--server) ou --spn"},
		{"KDC_ERR_CLIENT_REVOKED", "compte désactivé, verrouillé ou expiré"},
		{"KDC_ERR_KEY_EXPIRED", "mot de passe expiré"},
		{"KDC_ERR_ETYPE_NOSUPP", "aucun chiffrement commun (le compte n'a peut-être que des clés DES/RC4)"},
		{"KDC_ERR_POLICY", "politique du KDC : silo ou stratégie d'authentification (comptes tier 0) limitant les postes autorisés, ce qui exige le blindage FAST que seul Windows fournit ; utiliser --auth sspi depuis un poste autorisé"},
		{"KRB_AP_ERR_MODIFIED", "le DC n'a pas pu déchiffrer le ticket (SPN dupliqué ou mauvais DC)"},
	}
	for _, h := range hints {
		if strings.Contains(msg, h.code) {
			return fmt.Errorf("%w (%s)", err, h.hint)
		}
	}
	return err
}
