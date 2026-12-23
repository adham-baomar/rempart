// internal/cli/credentials.go
//
// Obtention des secrets sans jamais les accepter en argument de ligne de
// commande (ils seraient visibles dans l'historique du shell et dans la liste
// des processus, y compris pour d'autres utilisateurs du poste).
//
// Ordre de recherche :
//  1. variables d'environnement RMP_PASSWORD (mot de passe) ou RMP_NTHASH (hash NT) ;
//  2. --password-stdin : première ligne de l'entrée standard (pipelines, coffres) ;
//  3. saisie masquée au terminal, seulement si un mot de passe est nécessaire.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	ldapc "github.com/adham-baomar/rempart/internal/collector/ldap"
)

const (
	envPassword = "RMP_PASSWORD"
	envNTHash   = "RMP_NTHASH"
)

// secretSource abstrait l'environnement, l'entrée standard et le terminal pour les tests.
type secretSource struct {
	getenv     func(string) string
	stdin      io.Reader
	isTerminal func() bool
	readSecret func(prompt string) (string, error)
}

func defaultSecretSource(stderr io.Writer) secretSource {
	fd := int(os.Stdin.Fd())
	return secretSource{
		getenv:     os.Getenv,
		stdin:      os.Stdin,
		isTerminal: func() bool { return term.IsTerminal(fd) },
		readSecret: func(prompt string) (string, error) {
			fmt.Fprint(stderr, prompt)
			b, err := term.ReadPassword(fd)
			fmt.Fprintln(stderr)
			return string(b), err
		},
	}
}

// needsPassword indique si la méthode choisie réclame un mot de passe saisi.
func needsPassword(cred ldapc.Credentials) bool {
	if cred.Username == "" || cred.Password != "" || cred.NTHash != "" {
		return false
	}
	switch cred.Method {
	case ldapc.AuthSSPI:
		return false
	case ldapc.AuthKerberos, ldapc.AuthAuto, "":
		// Kerberos avec keytab ou cache de tickets : pas de mot de passe.
		return cred.Keytab == "" && cred.CCache == ""
	default: // simple, ntlm
		return true
	}
}

// resolveSecrets complète cred.Password / cred.NTHash selon l'ordre documenté.
func resolveSecrets(cred *ldapc.Credentials, passwordStdin bool, src secretSource) error {
	if v := src.getenv(envNTHash); v != "" {
		cred.NTHash = strings.TrimSpace(v)
	}
	if v := src.getenv(envPassword); v != "" {
		cred.Password = v
	}
	if passwordStdin {
		if cred.Password != "" {
			return newUsageError("--password-stdin et %s sont incompatibles", envPassword)
		}
		line, err := bufio.NewReader(src.stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("lecture du mot de passe sur l'entrée standard : %w", err)
		}
		cred.Password = strings.TrimRight(line, "\r\n")
		if cred.Password == "" {
			return newUsageError("--password-stdin : aucun mot de passe reçu sur l'entrée standard")
		}
	}
	if !needsPassword(*cred) {
		return nil
	}
	if !src.isTerminal() {
		return newUsageError("mot de passe requis pour %s : définir %s, utiliser --password-stdin, ou lancer depuis un terminal", cred.Username, envPassword)
	}
	pw, err := src.readSecret(fmt.Sprintf("Mot de passe de %s : ", cred.Username))
	if err != nil {
		return fmt.Errorf("saisie du mot de passe : %w", err)
	}
	if pw == "" {
		return newUsageError("mot de passe vide")
	}
	cred.Password = pw
	return nil
}
