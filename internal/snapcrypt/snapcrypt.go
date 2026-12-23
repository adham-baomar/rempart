// internal/snapcrypt/snapcrypt.go
//
// Chiffrement des snapshots au format « age » (https://age-encryption.org/v1),
// avec des clés hybrides X25519 + ML-KEM-768 : un snapshot intercepté
// aujourd'hui ne devient pas lisible avec un ordinateur quantique. Le poste de
// collecte n'a que la clé publique ; il ne peut pas relire ce qu'il a écrit.
package snapcrypt

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const (
	magic = "age-encryption.org/v1\n"
	// maxKeyFile borne la lecture d'un fichier de clé.
	maxKeyFile = 1 << 20
)

// GenerateKey crée une paire de clés. private est le contenu du fichier de clé
// privée, protégé par passphrase si elle n'est pas vide ; public celui du
// fichier de clé publique, à copier sur le poste de collecte.
func GenerateKey(passphrase string, now time.Time) (private, public []byte, err error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, nil, fmt.Errorf("génération de la clé : %w", err)
	}
	stamp := now.UTC().Format(time.RFC3339)
	public = []byte("# Rempart, clé publique de chiffrement des snapshots, créée le " + stamp + "\n" + id.Recipient().String() + "\n")
	private = []byte("# Rempart, clé PRIVÉE de déchiffrement des snapshots, créée le " + stamp + "\n" + id.String() + "\n")
	if passphrase == "" {
		return private, public, nil
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, r)
	if err != nil {
		return nil, nil, err
	}
	if _, err := w.Write(private); err != nil {
		return nil, nil, err
	}
	if err := errors.Join(w.Close(), a.Close()); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), public, nil
}

// Recipients lit des destinataires : chaque valeur est une clé publique
// (« age1… ») ou le chemin d'un fichier qui en contient.
func Recipients(specs []string) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, s := range specs {
		data := []byte(s)
		if !strings.HasPrefix(s, "age1") {
			var err error
			if data, err = readKeyFile(s); err != nil {
				return nil, err
			}
		}
		r, err := age.ParseRecipients(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("clé publique %.60q : %w", s, err)
		}
		out = append(out, r...)
	}
	return out, nil
}

// Identities lit un fichier de clé privée ; passphrase n'est appelée que si le
// fichier est protégé.
func Identities(path string, passphrase func() (string, error)) ([]age.Identity, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte(armor.Header)) {
		pw, err := passphrase()
		if err != nil {
			return nil, err
		}
		id, err := age.NewScryptIdentity(pw)
		if err != nil {
			return nil, err
		}
		r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), id)
		if err != nil {
			return nil, fmt.Errorf("%s : phrase de passe refusée ou fichier abîmé", path)
		}
		if data, err = io.ReadAll(io.LimitReader(r, maxKeyFile)); err != nil {
			return nil, fmt.Errorf("%s : %w", path, err)
		}
	}
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s : clé privée illisible : %w", path, err)
	}
	return ids, nil
}

func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("fichier de clé : %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, fmt.Errorf("fichier de clé %s : %w", path, err)
	}
	if len(data) > maxKeyFile {
		return nil, fmt.Errorf("fichier de clé %s : trop gros", path)
	}
	return data, nil
}

// Encrypt chiffre vers w ; fermer le résultat termine le fichier.
func Encrypt(w io.Writer, to []age.Recipient) (io.WriteCloser, error) {
	return age.Encrypt(w, to...)
}

// IsEncrypted indique si r commence par un en-tête age, sans rien consommer.
func IsEncrypted(r *bufio.Reader) bool {
	head, _ := r.Peek(len(magic))
	return string(head) == magic
}

// Decrypt renvoie le contenu clair. Une troncature ou une altération donne une
// erreur à la lecture : il faut lire jusqu'à la fin.
func Decrypt(r io.Reader, ids []age.Identity) (io.Reader, error) {
	out, err := age.Decrypt(r, ids...)
	if err != nil {
		return nil, fmt.Errorf("déchiffrement : %w", err)
	}
	return out, nil
}
