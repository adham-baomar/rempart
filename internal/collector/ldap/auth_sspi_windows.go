// internal/collector/ldap/auth_sspi_windows.go
//
//go:build windows

// SSO Windows : bind GSSAPI avec le ticket Kerberos de la session courante,
// via SSPI (secur32.dll). Aucun secret n'est saisi ni manipulé par rempart.
// Sur LDAPS/StartTLS, le channel binding tls-server-end-point est fourni à
// SSPI, ce qui satisfait LdapEnforceChannelBinding=2.
package ldap

import (
	"errors"
	"fmt"
	"net"

	ldapgssapi "github.com/go-ldap/ldap/v3/gssapi"
)

func (c *Conn) bindSSPI(cred Credentials) (bool, error) {
	if cred.Username != "" || cred.Password != "" || cred.NTHash != "" {
		return false, errors.New("sspi utilise la session Windows courante : ne pas fournir de compte (utiliser --auth kerberos ou ntlm avec des identifiants explicites, ou runas /netonly)")
	}
	spn := cred.SPN
	if spn == "" {
		host := c.info.Target.Host
		if net.ParseIP(host) != nil {
			return false, fmt.Errorf("Kerberos a besoin du FQDN du DC pour construire le SPN ldap/<fqdn> : se connecter avec --server <fqdn> (connecté à %s) ou préciser --spn", host)
		}
		spn = "ldap/" + host
	}

	var (
		client *ldapgssapi.SSPIClient
		err    error
		cb     bool
	)
	if st, ok := c.c.TLSConnectionState(); ok && len(st.PeerCertificates) > 0 {
		client, err = ldapgssapi.NewSSPIClientWithChannelBinding(st.PeerCertificates[0])
		cb = err == nil
	} else {
		client, err = ldapgssapi.NewSSPIClient()
	}
	if err != nil {
		return false, fmt.Errorf("acquisition des identifiants de la session Windows : %w", err)
	}
	defer client.Close()

	if err := c.c.GSSAPIBind(client, spn, ""); err != nil {
		return false, err
	}
	return cb, nil
}
