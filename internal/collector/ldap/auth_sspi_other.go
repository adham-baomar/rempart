// internal/collector/ldap/auth_sspi_other.go
//
//go:build !windows

// Hors Windows, SSPI n'existe pas : resolveAuthMethod refuse déjà la méthode,
// cette implémentation ne sert qu'à garder une API identique sur toutes les plateformes.
package ldap

import "errors"

func (c *Conn) bindSSPI(Credentials) (bool, error) {
	return false, errors.New("la méthode sspi (SSO Windows) n'existe que sous Windows ; utiliser kerberos (kinit + --auth kerberos)")
}
