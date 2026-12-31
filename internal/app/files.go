// internal/app/files.go
//
// Lectures bornées et vérification des signatures détachées (<fichier>.sig).
package app

import (
	"fmt"
	"io"
	"os"

	"github.com/adham-baomar/rempart/internal/evidence"
)

// SigSuffix est l'extension d'une signature détachée.
const SigSuffix = ".sig"

// maxSignersSize borne un fichier de clés publiques.
const maxSignersSize = 1 << 20

// ReadLimited lit un fichier d'au plus max octets.
func ReadLimited(path string, max int64) ([]byte, error) {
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

// HashFile calcule les empreintes d'un fichier.
func HashFile(path string) (evidence.Digests, error) {
	f, err := os.Open(path)
	if err != nil {
		return evidence.Digests{}, err
	}
	defer f.Close()
	return evidence.Hash(f)
}

// VerifyFile vérifie <path>.sig et rend le signataire et les empreintes lues.
func VerifyFile(path string, signers []evidence.Signer) (evidence.Signer, evidence.Digests, error) {
	sig, err := ReadLimited(path+SigSuffix, evidence.MaxSignatureSize)
	if err != nil {
		return evidence.Signer{}, evidence.Digests{}, fmt.Errorf("signature : %w", err)
	}
	d, err := HashFile(path)
	if err != nil {
		return evidence.Signer{}, evidence.Digests{}, err
	}
	s, err := evidence.Verify(sig, d, signers)
	return s, d, err
}

// LoadSigners lit une clé publique ou une liste allowed_signers. what nomme
// ces signataires dans le message d'erreur.
func LoadSigners(path, what string) ([]evidence.Signer, error) {
	data, err := ReadLimited(path, maxSignersSize)
	if err != nil {
		return nil, Invalid("signataires %s : %v", what, err)
	}
	signers, err := evidence.ParseSigners(data)
	if err != nil {
		return nil, Invalid("signataires %s : %v", what, err)
	}
	return signers, nil
}
