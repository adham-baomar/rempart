// internal/evidence/sshsig.go
//
// Signature des preuves (snapshots, rapports) au format « SSHSIG » d'OpenSSH,
// avec des clés Ed25519. Le format est celui de « ssh-keygen -Y sign » : une
// signature faite par Rempart se vérifie aussi avec ssh-keygen, sans Rempart,
// et l'inverse. Une signature lie un contenu à une clé ; elle ne porte ni date
// ni nom de fichier.
package evidence

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Namespace sépare ces signatures de tout autre usage de la même clé (dont la
// signature des versions de Rempart).
const Namespace = "rempart-evidence"

const (
	magic      = "SSHSIG"
	sigVersion = 1
	pemType    = "SSH SIGNATURE"
	// MaxSignatureSize borne la lecture d'un fichier de signature.
	MaxSignatureSize = 16 << 10
)

// Digests sont les empreintes d'un fichier : SHA-512 pour la signature,
// SHA-256 pour la comparer à celle d'un rapport.
type Digests struct {
	SHA256 string
	sha512 []byte
}

// Hash lit r jusqu'au bout.
func Hash(r io.Reader) (Digests, error) {
	h256, h512 := sha256.New(), sha512.New()
	if _, err := io.Copy(io.MultiWriter(h256, h512), r); err != nil {
		return Digests{}, err
	}
	return Digests{SHA256: hex.EncodeToString(h256.Sum(nil)), sha512: h512.Sum(nil)}, nil
}

type envelope struct {
	Version       uint32
	PublicKey     []byte
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Signature     []byte
}

type signedData struct {
	Namespace     string
	Reserved      string
	HashAlgorithm string
	Hash          []byte
}

func message(namespace, algorithm string, sum []byte) []byte {
	return append([]byte(magic), ssh.Marshal(signedData{Namespace: namespace, HashAlgorithm: algorithm, Hash: sum})...)
}

// Sign signe les empreintes d'un fichier avec une clé Ed25519.
func Sign(signer ssh.Signer, d Digests) ([]byte, error) {
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("clé %s : seules les clés Ed25519 sont admises", signer.PublicKey().Type())
	}
	sig, err := signer.Sign(rand.Reader, message(Namespace, "sha512", d.sha512))
	if err != nil {
		return nil, fmt.Errorf("signature : %w", err)
	}
	blob := append([]byte(magic), ssh.Marshal(envelope{
		Version: sigVersion, PublicKey: signer.PublicKey().Marshal(), Namespace: Namespace,
		HashAlgorithm: "sha512", Signature: ssh.Marshal(sig),
	})...)

	// ssh-keygen coupe le base64 à 70 colonnes.
	b64 := base64.StdEncoding.EncodeToString(blob)
	var out strings.Builder
	out.WriteString("-----BEGIN " + pemType + "-----\n")
	for len(b64) > 70 {
		out.WriteString(b64[:70] + "\n")
		b64 = b64[70:]
	}
	out.WriteString(b64 + "\n-----END " + pemType + "-----\n")
	return []byte(out.String()), nil
}

// Signer est une clé publique autorisée à signer.
type Signer struct {
	Name string
	Key  ssh.PublicKey
}

// Erreurs de vérification.
var (
	ErrUnknownSigner = errors.New("signature faite par une clé absente des signataires autorisés")
	ErrBadSignature  = errors.New("signature invalide : le fichier a été modifié ou la signature ne le concerne pas")
)

// Verify vérifie armored sur les empreintes d. Il renvoie le signataire
// autorisé dont la clé a signé.
func Verify(armored []byte, d Digests, signers []Signer) (Signer, error) {
	block, rest := pem.Decode(armored)
	if block == nil || block.Type != pemType || len(bytes.TrimSpace(rest)) != 0 {
		return Signer{}, errors.New("fichier de signature illisible (format SSH SIGNATURE attendu)")
	}
	body, ok := bytes.CutPrefix(block.Bytes, []byte(magic))
	if !ok {
		return Signer{}, errors.New("fichier de signature illisible (préambule SSHSIG absent)")
	}
	var env envelope
	if err := ssh.Unmarshal(body, &env); err != nil {
		return Signer{}, fmt.Errorf("fichier de signature illisible : %w", err)
	}
	if env.Version != sigVersion {
		return Signer{}, fmt.Errorf("signature en version %d, inconnue", env.Version)
	}
	if env.Namespace != Namespace {
		return Signer{}, fmt.Errorf("signature faite pour l'usage %.40q et non %q", env.Namespace, Namespace)
	}
	if env.HashAlgorithm != "sha512" {
		return Signer{}, fmt.Errorf("empreinte %.20q non admise (sha512 attendu)", env.HashAlgorithm)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(env.Signature, &sig); err != nil {
		return Signer{}, fmt.Errorf("fichier de signature illisible : %w", err)
	}
	for _, s := range signers {
		// La clé vérifiée est celle de la liste, jamais celle du fichier.
		if !bytes.Equal(s.Key.Marshal(), env.PublicKey) {
			continue
		}
		if sig.Format != ssh.KeyAlgoED25519 || s.Key.Verify(message(env.Namespace, env.HashAlgorithm, d.sha512), &sig) != nil {
			return Signer{}, ErrBadSignature
		}
		return s, nil
	}
	return Signer{}, ErrUnknownSigner
}

// ParseSigners lit une liste de signataires : lignes « nom [options] ssh-ed25519
// clé » (format allowed_signers d'OpenSSH) ou clés publiques seules (fichier
// .pub). Une restriction que Rempart ne sait pas appliquer (date de validité,
// autorité de certification) est une erreur, jamais ignorée.
func ParseSigners(data []byte) ([]Signer, error) {
	var out []Signer
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, rest := "", line
		if !strings.HasPrefix(line, ssh.KeyAlgoED25519+" ") {
			var ok bool
			if name, rest, ok = strings.Cut(line, " "); !ok {
				return nil, fmt.Errorf("signataires, ligne %d : « nom ssh-ed25519 clé » attendu", i+1)
			}
		}
		key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			return nil, fmt.Errorf("signataires, ligne %d : clé illisible", i+1)
		}
		if key.Type() != ssh.KeyAlgoED25519 {
			return nil, fmt.Errorf("signataires, ligne %d : clé %s, Ed25519 attendu", i+1, key.Type())
		}
		if name == "" {
			name = comment
		}
		if name == "" {
			name = ssh.FingerprintSHA256(key)
		}
		skip := false
		for _, o := range options {
			value, ok := strings.CutPrefix(o, "namespaces=")
			if !ok {
				return nil, fmt.Errorf("signataires, ligne %d : option %.40q non prise en charge", i+1, o)
			}
			if !strings.Contains(","+strings.Trim(value, `"`)+",", ","+Namespace+",") {
				skip = true // clé réservée à un autre usage
			}
		}
		if !skip {
			out = append(out, Signer{Name: name, Key: key})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("signataires : aucune clé utilisable pour " + Namespace)
	}
	return out, nil
}
