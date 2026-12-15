// internal/collector/sysvol/reader_other.go
//
// Hors Windows, aucun lecteur SYSVOL natif : la source smb_sysvol n'est pas
// collectée et les règles qui en dépendent sont « non évaluées ».

//go:build !windows

package sysvol

// NativeReader renvoie le lecteur du système, ou nil s'il n'y en a pas.
func NativeReader() Reader { return nil }
