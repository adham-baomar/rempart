// internal/collector/ldap/auth.go
//
// Authentification sur une connexion établie par Dial (conn.go).
//
// Méthodes prises en charge :
//
//	simple   : bind LDAP simple (UPN, DN ou DOMAINE\compte). Refusé hors TLS,
//	           car le mot de passe circulerait en clair.
//	ntlm     : NTLMv2 par mot de passe ou par hash NT (pass-the-hash d'un compte
//	           d'audit). Pas de channel binding : échoue si le DC l'impose (« Always »).
//	kerberos : GSSAPI via gokrb5 (ccache, keytab ou mot de passe), avec channel
//	           binding TLS (RFC 5929 tls-server-end-point) ; voir auth_kerberos.go.
//	sspi     : Windows uniquement, SSO avec le ticket de la session courante,
//	           avec channel binding sur TLS ; voir auth_sspi_windows.go.
//
// Aucune méthode ne retente automatiquement avec une autre en cas d'échec : un
// outil d'audit ne doit jamais provoquer de verrouillage de compte.
//
// Après le bind, l'identité est confirmée par l'opération « Who am I? »
// (RFC 4532), qui rejette aussi tout bind resté anonyme.
package ldap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"

	goldap "github.com/go-ldap/ldap/v3"
)

// AuthMethod désigne une méthode d'authentification.
type AuthMethod string

const (
	AuthAuto     AuthMethod = "auto"
	AuthSimple   AuthMethod = "simple"
	AuthNTLM     AuthMethod = "ntlm"
	AuthKerberos AuthMethod = "kerberos"
	AuthSSPI     AuthMethod = "sspi"
)

// ParseAuthMethod convertit une valeur de ligne de commande.
func ParseAuthMethod(s string) (AuthMethod, error) {
	switch m := AuthMethod(strings.ToLower(strings.TrimSpace(s))); m {
	case "", AuthAuto:
		return AuthAuto, nil
	case AuthSimple, AuthNTLM, AuthKerberos, AuthSSPI:
		return m, nil
	default:
		return "", fmt.Errorf("méthode d'authentification inconnue %q (attendu : auto, simple, ntlm, kerberos ou sspi)", s)
	}
}

// Credentials décrit l'identité du compte d'audit. Le mot de passe n'est jamais
// journalisé ni recopié dans le snapshot.
type Credentials struct {
	Method AuthMethod

	// Username : « compte », « compte@corp.example.com », « CORP\compte » ou un DN (simple).
	Username string
	// Domain : domaine NetBIOS ou DNS (NTLM), royaume Kerberos (déduit si absent).
	Domain   string
	Password string
	// NTHash : hash NT hexadécimal (32 caractères), NTLM uniquement.
	NTHash string

	// Kerberos.
	CCache   string // chemin du cache de tickets ; défaut : $KRB5CCNAME
	Keytab   string // chemin d'un keytab
	Krb5Conf string // krb5.conf ; défaut : configuration minimale générée (KDC = DC connecté)
	KDC      string // « hôte » ou « hôte:port » ; défaut : DC connecté, port 88
	SPN      string // défaut : ldap/<FQDN du DC>
}

// BindInfo résume l'authentification réussie (recopiée dans le snapshot).
type BindInfo struct {
	Method         AuthMethod `json:"method"`
	Identity       string     `json:"identity"` // réponse de Who am I?, ex. « u:CORP\audit »
	ChannelBinding bool       `json:"channel_binding"`
	Encrypted      bool       `json:"encrypted"` // TLS actif
}

var ntHashRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// Bind authentifie la connexion. L'annulation de ctx ferme la connexion pour
// débloquer un échange en cours (go-ldap ne prend pas de contexte pour le bind).
func (c *Conn) Bind(ctx context.Context, cred Credentials) (BindInfo, error) {
	if c == nil || c.c == nil {
		return BindInfo{}, errors.New("connexion LDAP non initialisée")
	}
	method, err := resolveAuthMethod(cred, c.info.Target.Host, runtime.GOOS)
	if err != nil {
		return BindInfo{}, err
	}
	cred.Method = method
	tlsOn := c.info.Transport != TransportLDAP

	if !tlsOn {
		switch method {
		case AuthSimple:
			return BindInfo{}, errors.New("bind simple refusé sur LDAP en clair : le mot de passe circulerait en clair (utiliser --transport ldaps ou starttls)")
		default:
			c.log.Warn("authentification sur LDAP en clair : les données collectées ne sont pas chiffrées et un DC exigeant la signature LDAP refusera le bind",
				"méthode", method)
		}
	}

	stop := context.AfterFunc(ctx, func() { _ = c.c.Close() })
	defer stop()

	info := BindInfo{Method: method, Encrypted: tlsOn}
	switch method {
	case AuthSimple:
		err = c.bindSimple(cred)
	case AuthNTLM:
		err = c.bindNTLM(cred)
	case AuthKerberos:
		info.ChannelBinding, err = c.bindKerberos(cred)
	case AuthSSPI:
		info.ChannelBinding, err = c.bindSSPI(cred)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return BindInfo{}, ctxErr
	}
	if err != nil {
		return BindInfo{}, explainBindError(method, err)
	}

	who, err := c.c.WhoAmI(nil)
	if err != nil {
		return BindInfo{}, fmt.Errorf("vérification de l'identité (Who am I?) : %w", err)
	}
	info.Identity = strings.TrimSpace(who.AuthzID)
	if info.Identity == "" {
		return BindInfo{}, errors.New("le DC considère la session comme anonyme après le bind : identifiants ignorés")
	}
	c.log.Info("authentifié", "méthode", method, "identité", info.Identity,
		"tls", info.Encrypted, "channel_binding", info.ChannelBinding)
	return info, nil
}

// resolveAuthMethod choisit la méthode effective, sans jamais en essayer plusieurs.
func resolveAuthMethod(cred Credentials, dcHost, goos string) (AuthMethod, error) {
	m, err := ParseAuthMethod(string(cred.Method))
	if err != nil {
		return "", err
	}
	if m == AuthSSPI && goos != "windows" {
		return "", errors.New("la méthode sspi (SSO Windows) n'existe que sous Windows ; utiliser kerberos (kinit + --auth kerberos)")
	}
	if m != AuthAuto {
		return m, nil
	}

	hasSecret := cred.Password != "" || cred.NTHash != ""
	switch {
	case cred.NTHash != "":
		return AuthNTLM, nil
	case cred.Keytab != "", cred.CCache != "":
		return AuthKerberos, nil
	case cred.Username == "" && !hasSecret && goos == "windows":
		return AuthSSPI, nil
	case cred.Username == "" && !hasSecret && os.Getenv("KRB5CCNAME") != "":
		return AuthKerberos, nil
	case cred.Username != "" && cred.Password != "":
		// Kerberos exige le FQDN du DC (SPN) ; connecté par IP, on prend NTLM.
		if net.ParseIP(dcHost) != nil {
			return AuthNTLM, nil
		}
		return AuthKerberos, nil
	}
	return "", errors.New("aucun moyen d'authentification : fournir un compte et un mot de passe, un hash NT, un keytab, un cache Kerberos (KRB5CCNAME) ou, sous Windows, utiliser la session courante")
}

func (c *Conn) bindSimple(cred Credentials) error {
	if cred.Username == "" || cred.Password == "" {
		// Un bind simple avec mot de passe vide est un bind anonyme « réussi » (RFC 4513 §5.1.2).
		return errors.New("bind simple : compte et mot de passe obligatoires")
	}
	user := cred.Username
	if !strings.ContainsAny(user, `@\=`) && cred.Domain != "" {
		user = cred.Domain + `\` + user
	}
	_, err := c.c.SimpleBind(&goldap.SimpleBindRequest{Username: user, Password: cred.Password})
	return err
}

func (c *Conn) bindNTLM(cred Credentials) error {
	domain, user := splitDomainUser(cred.Username, cred.Domain)
	if user == "" {
		return errors.New("NTLM : compte obligatoire")
	}
	if cred.NTHash != "" {
		h := strings.TrimSpace(cred.NTHash)
		// Accepte « LM:NT » (format secretsdump) en ne gardant que la partie NT.
		if i := strings.LastIndexByte(h, ':'); i >= 0 {
			h = h[i+1:]
		}
		if !ntHashRe.MatchString(h) {
			return errors.New("NTLM : le hash NT doit compter 32 caractères hexadécimaux")
		}
		return c.c.NTLMBindWithHash(domain, user, strings.ToLower(h))
	}
	if cred.Password == "" {
		return errors.New("NTLM : mot de passe ou hash NT obligatoire")
	}
	return c.c.NTLMBind(domain, user, cred.Password)
}

// splitDomainUser accepte « DOMAINE\compte », « compte@domaine » et « compte ».
func splitDomainUser(username, defaultDomain string) (domain, user string) {
	username = strings.TrimSpace(username)
	if i := strings.IndexByte(username, '\\'); i >= 0 {
		return username[:i], username[i+1:]
	}
	if i := strings.LastIndexByte(username, '@'); i >= 0 {
		return username[i+1:], username[:i]
	}
	return defaultDomain, username
}

// Codes « data » renvoyés par AD dans le message de diagnostic d'un échec de bind.
var adBindDataCodes = map[string]string{
	"525":      "compte introuvable",
	"52e":      "identifiants invalides",
	"530":      "connexion interdite à cette heure",
	"531":      "connexion interdite depuis ce poste",
	"532":      "mot de passe expiré",
	"533":      "compte désactivé",
	"52f":      "restriction de compte (Protected Users, mot de passe vide ou stratégie interdisant cette méthode)",
	"568":      "trop d'identifiants de sécurité (jeton trop volumineux)",
	"701":      "compte expiré",
	"773":      "le mot de passe doit être changé",
	"775":      "compte verrouillé",
	"80090346": "channel binding exigé par le DC (LdapEnforceChannelBinding) et absent ou invalide",
}

var adDataRe = regexp.MustCompile(`data ([0-9a-fA-F]+)`)

// explainBindError traduit les échecs de bind en causes actionnables.
func explainBindError(method AuthMethod, err error) error {
	var le *goldap.Error
	if !errors.As(err, &le) {
		return fmt.Errorf("authentification %s : %w", method, explainKerberosError(err))
	}
	diag := ""
	if le.Err != nil {
		diag = le.Err.Error()
	}
	if m := adDataRe.FindStringSubmatch(diag); m != nil {
		if cause, ok := adBindDataCodes[strings.ToLower(m[1])]; ok {
			hint := ""
			switch {
			case strings.EqualFold(m[1], "80090346") && method == AuthNTLM:
				hint = " ; NTLM ne transmet pas de channel binding ici : utiliser --auth kerberos"
			case strings.EqualFold(m[1], "52f") && method == AuthNTLM:
				hint = " ; les membres de Protected Users ne peuvent pas utiliser NTLM : utiliser --auth kerberos, ou --auth sspi sous Windows"
			}
			return fmt.Errorf("authentification %s refusée : %s%s : %w", method, cause, hint, err)
		}
	}
	switch le.ResultCode {
	case goldap.LDAPResultStrongAuthRequired:
		return fmt.Errorf("authentification %s refusée : le DC exige la signature LDAP ; utiliser --transport ldaps ou starttls : %w", method, err)
	case goldap.LDAPResultConfidentialityRequired:
		return fmt.Errorf("authentification %s refusée : le DC exige une connexion chiffrée ; utiliser --transport ldaps ou starttls : %w", method, err)
	case goldap.LDAPResultInvalidCredentials:
		return fmt.Errorf("authentification %s refusée : identifiants invalides : %w", method, err)
	}
	return fmt.Errorf("authentification %s : %w", method, err)
}
