// internal/collector/careg/reader_other.go
//
// Hors Windows, aucun lecteur de registre distant : la source rpc_registry
// n'est pas collectée et les règles qui en dépendent sont « non évaluées ».

//go:build !windows

package careg

// NativeReader renvoie le lecteur du système, ou nil s'il n'y en a pas.
func NativeReader() Reader { return nil }
