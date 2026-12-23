// internal/cli/crypt.go
//
// « rempart keygen » et lecture des snapshots chiffrés (--identity). La phrase
// de passe d'une clé n'est jamais acceptée en argument : variable
// RMP_KEY_PASSPHRASE ou saisie masquée.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/snapcrypt"
)

const envKeyPassphrase = "RMP_KEY_PASSPHRASE"

// minPassphrase : longueur minimale d'une phrase de passe de clé.
const minPassphrase = 12

func newKeygenCommand(a *app) *cobra.Command {
	var out string
	var noPassphrase bool
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Crée la paire de clés qui chiffre les snapshots (collect --encrypt-to)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pubPath := out + ".pub"
			for _, p := range []string{out, pubPath} {
				if _, err := os.Stat(p); err == nil {
					return newUsageError("%s existe déjà : une clé n'est jamais écrasée", p)
				}
			}
			var pw string
			if !noPassphrase {
				var err error
				if pw, err = newPassphrase(a.secrets()); err != nil {
					return err
				}
			}
			private, public, err := snapcrypt.GenerateKey(pw, time.Now())
			if err != nil {
				return err
			}
			if err := writeNewFile(out, private); err != nil {
				return err
			}
			if err := writeNewFile(pubPath, public); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "Clé privée  : %s (à garder sur le poste d'analyse, et une copie hors ligne)\n", out)
			fmt.Fprintf(w, "Clé publique : %s (à copier sur le poste de collecte)\n", pubPath)
			fmt.Fprintln(w, "Une clé privée perdue rend les snapshots illisibles.")
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "output", "o", "rempart-cle.txt", "fichier de la clé privée ; la clé publique reçoit le suffixe .pub")
	cmd.Flags().BoolVar(&noPassphrase, "no-passphrase", false, "ne pas protéger la clé privée par une phrase de passe")
	return cmd
}

func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("écriture de la clé : %w", err)
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("écriture de la clé : %w", err)
	}
	return nil
}

func newPassphrase(src secretSource) (string, error) {
	if pw := src.getenv(envKeyPassphrase); pw != "" {
		return checkPassphrase(pw)
	}
	if !src.isTerminal() {
		return "", newUsageError("phrase de passe requise : définir %s, lancer depuis un terminal, ou --no-passphrase", envKeyPassphrase)
	}
	first, err := src.readSecret(fmt.Sprintf("Phrase de passe de la clé (%d caractères au moins) : ", minPassphrase))
	if err != nil {
		return "", err
	}
	again, err := src.readSecret("Phrase de passe, à nouveau : ")
	if err != nil {
		return "", err
	}
	if first != again {
		return "", newUsageError("les deux saisies diffèrent")
	}
	return checkPassphrase(first)
}

func checkPassphrase(pw string) (string, error) {
	if len([]rune(strings.TrimSpace(pw))) < minPassphrase {
		return "", newUsageError("phrase de passe trop courte (%d caractères au moins)", minPassphrase)
	}
	return pw, nil
}

// inputOpener lit les snapshots, chiffrés ou non. La clé privée n'est ouverte
// (et sa phrase de passe demandée) qu'une fois, au premier fichier chiffré.
type inputOpener struct {
	identity string
	secrets  secretSource
	ids      []age.Identity
}

func (o *inputOpener) open(path string) (model.Input, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.Input{}, newUsageError("snapshot illisible : %v", err)
	}
	defer f.Close()
	br := bufio.NewReader(f)
	var r io.Reader = br
	if snapcrypt.IsEncrypted(br) {
		if o.identity == "" {
			return model.Input{}, newUsageError("%s est chiffré : indiquer la clé privée avec --identity", path)
		}
		if o.ids == nil {
			if o.ids, err = snapcrypt.Identities(o.identity, o.passphrase); err != nil {
				return model.Input{}, newUsageError("%v", err)
			}
		}
		if r, err = snapcrypt.Decrypt(br, o.ids); err != nil {
			return model.Input{}, newUsageError("%s : %v", path, err)
		}
	}
	return model.ReadInput(r)
}

func (o *inputOpener) passphrase() (string, error) {
	if pw := o.secrets.getenv(envKeyPassphrase); pw != "" {
		return pw, nil
	}
	if !o.secrets.isTerminal() {
		return "", fmt.Errorf("clé protégée : définir %s ou lancer depuis un terminal", envKeyPassphrase)
	}
	return o.secrets.readSecret("Phrase de passe de la clé " + o.identity + " : ")
}

const identityHelp = "fichier de clé privée (rempart keygen) pour lire un snapshot chiffré"
