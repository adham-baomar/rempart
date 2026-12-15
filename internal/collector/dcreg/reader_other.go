// internal/collector/dcreg/reader_other.go
//
// Hors Windows, aucun lecteur : la source rpc_dc_registry n'est pas collectée
// et l'analyse s'appuie sur les paramètres des GPO.

//go:build !windows

package dcreg

// NativeReader renvoie le lecteur du système, ou nil s'il n'y en a pas.
func NativeReader() Reader { return nil }
