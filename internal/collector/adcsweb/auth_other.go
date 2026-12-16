// internal/collector/adcsweb/auth_other.go
//
//go:build !windows

package adcsweb

// NativeAuthenticator : pas de jeton de session hors Windows (EPA non testée).
func NativeAuthenticator() Authenticator { return nil }
