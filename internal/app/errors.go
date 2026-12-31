// internal/app/errors.go
//
// Package app réunit la logique d'audit partagée par la ligne de commande
// (internal/cli) et, à partir de la v4.0, par l'interface « rempart ui » :
// lecture des snapshots, préparation d'une analyse, analyse d'un domaine et
// dérive du Tier 0. Il n'écrit rien à l'écran et ne pose aucune question.
package app

import "fmt"

// InputError signale une demande à corriger par l'utilisateur (fichier absent,
// option incohérente…), par opposition à une panne. La ligne de commande en
// fait une erreur d'usage, l'interface un message à côté du champ.
type InputError struct{ Err error }

func (e *InputError) Error() string { return e.Err.Error() }

// Unwrap donne la cause.
func (e *InputError) Unwrap() error { return e.Err }

// Invalid construit une InputError.
func Invalid(format string, a ...any) error {
	return &InputError{Err: fmt.Errorf(format, a...)}
}
