// internal/cli/crypt.go
//
// « rempart keygen » et lecture des snapshots chiffrés (--identity). La phrase
// de passe d'une clé n'est jamais acceptée en argument : variable
// RMP_KEY_PASSPHRASE ou saisie masquée.
package cli

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/spf13/cobra"

	"github.com/adham-baomar/rempart/internal/fsutil"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/snapcrypt"
)

const envKeyPassphrase = "RMP_KEY_PASSPHRASE"

// minPassphrase : longueur minimale d'une phrase de passe de clé.
const minPassphrase = 12

func newKeygenCommand(a *app) *cobra.Command {
	var out string
	var noPassphrase, signing bool
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Crée une paire de clés : chiffrement des snapshots, ou signature des preuves (--sign)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if signing && !cmd.Flags().Changed("output") {
				out = "rempart-signature"
			}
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
			var private, public []byte
			var err error
			if signing {
				private, public, err = generateSigningKey(pw)
			} else {
				private, public, err = snapcrypt.GenerateKey(pw, time.Now())
			}
			if err != nil {
				return err
			}
			if err := writeNewFile(out, private, fsutil.CreateNew); err != nil {
				return err
			}
			if err := writeNewFile(pubPath, public, createPublic); err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if signing {
				fmt.Fprintf(w, "Clé privée de signature : %s (à garder par l'auditeur, et une copie hors ligne)\n", out)
				fmt.Fprintf(w, "Clé publique : %s (à remettre à qui vérifie, par un canal sûr)\n", pubPath)
				return nil
			}
			fmt.Fprintf(w, "Clé privée  : %s (à garder sur le poste d'analyse, et une copie hors ligne)\n", out)
			fmt.Fprintf(w, "Clé publique : %s (à copier sur le poste de collecte)\n", pubPath)
			fmt.Fprintln(w, "Une clé privée perdue rend les snapshots illisibles.")
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "output", "o", "rempart-cle.txt", "fichier de la clé privée ; la clé publique reçoit le suffixe .pub")
	cmd.Flags().BoolVar(&signing, "sign", false, "créer une clé de signature Ed25519 (défaut de --output : rempart-signature)")
	cmd.Flags().BoolVar(&noPassphrase, "no-passphrase", false, "ne pas protéger la clé privée par une phrase de passe")
	return cmd
}

// writeNewFile écrit un fichier qui n'existe pas encore. La clé publique est
// faite pour être copiée ailleurs : elle garde les droits du dossier.
func writeNewFile(path string, data []byte, create func(string) (*os.File, error)) error {
	f, err := create(path)
	if err != nil {
		return fmt.Errorf("écriture de la clé : %w", err)
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("écriture de la clé : %w", err)
	}
	return nil
}

func createPublic(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	// notice : où dire quel fichier « latest » désigne.
	notice io.Writer
	ids    []age.Identity
	// read : empreinte de chaque fichier lu, dans l'ordre.
	read []report.InputFile
}

func (o *inputOpener) open(path string) (model.Input, error) {
	path, err := o.resolve(path)
	if err != nil {
		return model.Input{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return model.Input{}, newUsageError("snapshot illisible : %v", err)
	}
	defer f.Close()
	// L'empreinte porte sur le fichier tel qu'il est sur le disque (chiffré ou
	// non) : sha256sum et Get-FileHash la recalculent.
	sum := sha256.New()
	br := bufio.NewReader(io.TeeReader(f, sum))
	var r io.Reader = br
	encrypted := false
	if snapcrypt.IsEncrypted(br) {
		encrypted = true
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
	in, err := model.ReadInput(r)
	if err != nil {
		return in, err
	}
	// Ce que le décodeur n'a pas consommé entre aussi dans l'empreinte.
	if _, err := io.Copy(io.Discard, br); err != nil {
		return model.Input{}, fmt.Errorf("%s : %w", path, err)
	}
	o.read = append(o.read, report.InputFile{Name: filepath.Base(path), SHA256: hex.EncodeToString(sum.Sum(nil)), Encrypted: encrypted})
	return in, nil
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
