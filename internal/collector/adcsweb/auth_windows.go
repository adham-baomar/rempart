// internal/collector/adcsweb/auth_windows.go
//
//go:build windows

package adcsweb

import (
	"fmt"

	"github.com/alexbrainman/sspi"
	"github.com/alexbrainman/sspi/kerberos"
)

// NativeAuthenticator : jetons Kerberos de la session Windows courante (SSPI).
func NativeAuthenticator() Authenticator { return sspiAuth{} }

type sspiAuth struct{}

func (sspiAuth) Token(spn string, cb []byte) ([]byte, error) {
	creds, err := kerberos.AcquireCurrentUserCredentials()
	if err != nil {
		return nil, fmt.Errorf("identifiants de la session : %w", err)
	}
	defer creds.Release()
	const flags = sspi.ISC_REQ_MUTUAL_AUTH
	var (
		ctx *kerberos.ClientContext
		out []byte
	)
	if cb != nil {
		ctx, _, out, err = kerberos.NewClientContextWithChannelBindings(creds, spn, flags, cb)
	} else {
		ctx, _, out, err = kerberos.NewClientContextWithFlags(creds, spn, flags)
	}
	if err != nil {
		return nil, err
	}
	defer ctx.Release()
	return out, nil
}
