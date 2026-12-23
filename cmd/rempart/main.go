// cmd/rempart/main.go
//
// Point d'entrée du binaire rempart. Il ne contient volontairement aucune
// logique : il installe la gestion des signaux (Ctrl+C / SIGTERM annulent
// proprement la collecte en cours via le contexte) et délègue à internal/cli.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/adham-baomar/rempart/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
