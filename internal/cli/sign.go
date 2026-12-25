// internal/cli/sign.go
//
// Commandes « rempart sign » et « rempart verify » : l'auditeur signe après la
// collecte et l'analyse, avec sa propre clé Ed25519 (« keygen --sign », ou une
// clé ssh-keygen existante). La signature prouve que le fichier n'a pas changé
// depuis, pas que la collecte était honnête.
package cli

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/adham-baomar/rempart/internal/evidence"
)

const (
	sigSuffix  = ".sig"
	keyComment = "rempart-signature"
)

// generateSigningKey crée une paire Ed25519 aux formats d'OpenSSH.
func generateSigningKey(passphrase string) (private, public []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("génération de la clé : %w", err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, keyComment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, keyComment, []byte(passphrase))
	}
	if err != nil {
		return nil, nil, fmt.Errorf("écriture de la clé : %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	line := ssh.MarshalAuthorizedKey(sshPub)
	public = append(line[:len(line)-1], []byte(" "+keyComment+"\n")...)
	return pem.EncodeToMemory(block), public, nil
}

func loadSigningKey(path string, src secretSource) (ssh.Signer, error) {
	data, err := readLimited(path, 1<<20)
	if err != nil {
		return nil, newUsageError("clé de signature : %v", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		pw := src.getenv(envKeyPassphrase)
		if pw == "" {
			if !src.isTerminal() {
				return nil, newUsageError("clé protégée : définir %s ou lancer depuis un terminal", envKeyPassphrase)
			}
			if pw, err = src.readSecret("Phrase de passe de la clé " + path + " : "); err != nil {
				return nil, err
			}
		}
		if signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(pw)); err != nil {
			return nil, newUsageError("%s : phrase de passe refusée ou fichier abîmé", path)
		}
		return signer, nil
	}
	if err != nil {
		return nil, newUsageError("%s : clé privée illisible : %v", path, err)
	}
	return signer, nil
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s : fichier trop gros", path)
	}
	return data, nil
}

func hashFile(path string) (evidence.Digests, error) {
	f, err := os.Open(path)
	if err != nil {
		return evidence.Digests{}, err
	}
	defer f.Close()
	return evidence.Hash(f)
}

func newSignCommand(a *app) *cobra.Command {
	var key string
	cmd := &cobra.Command{
		Use:   "sign <fichier>...",
		Short: "Signe des preuves (snapshot, rapports) : écrit <fichier>.sig",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if key == "" {
				return newUsageError("--key : clé privée de signature requise (rempart keygen --sign)")
			}
			// Tous les fichiers sont lus avant la phrase de passe et avant
			// d'écrire : une erreur ne laisse pas un lot à moitié signé.
			digests := make([]evidence.Digests, len(args))
			for i, path := range args {
				if sameFile(path+sigSuffix, key) {
					return newUsageError("%s : la signature écraserait la clé", path)
				}
				d, err := hashFile(path)
				if err != nil {
					return newUsageError("fichier à signer : %v", err)
				}
				digests[i] = d
			}
			signer, err := loadSigningKey(key, a.secrets())
			if err != nil {
				return err
			}
			for i, path := range args {
				sig, err := evidence.Sign(signer, digests[i])
				if err != nil {
					return newUsageError("%v", err)
				}
				if err := os.WriteFile(path+sigSuffix, sig, 0o600); err != nil {
					return fmt.Errorf("écriture de la signature : %w", err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Signé : %s (SHA-256 %s) -> %s\n", filepath.Base(path), digests[i].SHA256, path+sigSuffix)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Empreinte de la clé : %s\n", ssh.FingerprintSHA256(signer.PublicKey()))
			return nil
		},
	}
	cmd.Flags().StringVar(&key, "key", "", "clé privée Ed25519 (format OpenSSH)")
	return cmd
}

func newVerifyCommand(_ *app) *cobra.Command {
	var signersPath string
	cmd := &cobra.Command{
		Use:   "verify <fichier>...",
		Short: "Vérifie la signature de preuves (<fichier>.sig) contre les clés autorisées",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if signersPath == "" {
				return newUsageError("--signers : clé publique (.pub) ou liste allowed_signers requise")
			}
			data, err := readLimited(signersPath, 1<<20)
			if err != nil {
				return newUsageError("signataires : %v", err)
			}
			signers, err := evidence.ParseSigners(data)
			if err != nil {
				return newUsageError("%v", err)
			}
			w, failed := cmd.OutOrStdout(), 0
			for _, path := range args {
				s, d, err := verifyFile(path, signers)
				if err != nil {
					failed++
					fmt.Fprintf(w, "ÉCHEC  %s : %v\n", filepath.Base(path), err)
					continue
				}
				fmt.Fprintf(w, "Valide %s (SHA-256 %s)\n       signé par %s, clé %s\n",
					filepath.Base(path), d.SHA256, s.Name, ssh.FingerprintSHA256(s.Key))
			}
			if failed > 0 {
				return fmt.Errorf("%d fichier(s) sur %d sans signature valide", failed, len(args))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&signersPath, "signers", "", "clé publique (.pub) ou liste allowed_signers")
	return cmd
}

func verifyFile(path string, signers []evidence.Signer) (evidence.Signer, evidence.Digests, error) {
	sig, err := readLimited(path+sigSuffix, evidence.MaxSignatureSize)
	if err != nil {
		return evidence.Signer{}, evidence.Digests{}, fmt.Errorf("signature : %w", err)
	}
	d, err := hashFile(path)
	if err != nil {
		return evidence.Signer{}, evidence.Digests{}, err
	}
	s, err := evidence.Verify(sig, d, signers)
	return s, d, err
}

const signersHelp = "clé publique (.pub) ou liste allowed_signers : exige une signature valide de --exceptions (<fichier>.sig, « rempart sign »), sinon l'analyse s'arrête"

// exceptionSigners lit les signataires autorisés des exceptions ; nil sans
// --exceptions-signers.
func exceptionSigners(path, exceptionsPath string) ([]evidence.Signer, error) {
	if path == "" {
		return nil, nil
	}
	if exceptionsPath == "" {
		return nil, newUsageError("--exceptions-signers s'emploie avec --exceptions")
	}
	data, err := readLimited(path, 1<<20)
	if err != nil {
		return nil, newUsageError("signataires des exceptions : %v", err)
	}
	signers, err := evidence.ParseSigners(data)
	if err != nil {
		return nil, newUsageError("signataires des exceptions : %v", err)
	}
	return signers, nil
}
