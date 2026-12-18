// internal/collector/rpcprobe/transport_other.go

//go:build !windows

package rpcprobe

// NativeTransport : aucun transport hors Windows (les canaux nommés SMB sont
// ouverts avec l'identité de la session Windows).
func NativeTransport() Transport { return nil }
