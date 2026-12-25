// internal/tsa/tsa.go
//
// Horodatage RFC 3161, hors ligne : préparation de la demande à transmettre à
// une autorité de temps, puis vérification du jeton rendu. Rempart ne contacte
// aucun service : la demande et la réponse voyagent comme des fichiers.
package tsa

import (
	"bytes"
	"crypto"
	_ "crypto/sha256" // empreintes SHA-256
	_ "crypto/sha512" // empreintes SHA-384 et SHA-512
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// Request construit la demande (.tsq) : empreinte SHA-256 du document et
// certificat de l'autorité exigé dans la réponse.
func Request(document io.Reader) ([]byte, error) {
	return timestamp.CreateRequest(document, &timestamp.RequestOptions{Hash: crypto.SHA256, Certificates: true})
}

// Proof est le résultat d'une vérification réussie.
type Proof struct {
	// Time : date attestée par l'autorité de temps.
	Time time.Time
	// Accuracy : précision annoncée (zéro si l'autorité n'en donne pas).
	Accuracy time.Duration
	Signer   string
	Serial   string
}

// Verify contrôle qu'un jeton (réponse .tsr ou jeton seul) atteste ce
// document : empreinte, signature, et chaîne du certificat de l'autorité
// jusqu'à l'une des racines fournies, à la date attestée. La révocation du
// certificat n'est pas consultée.
func Verify(token []byte, document io.Reader, roots *x509.CertPool) (proof *Proof, err error) {
	// Le décodeur BER reçoit un fichier tiers : une panique devient une erreur.
	defer func() {
		if r := recover(); r != nil {
			proof, err = nil, fmt.Errorf("jeton illisible : %v", r)
		}
	}()
	ts, err := timestamp.ParseResponse(token)
	if err != nil {
		if bare, bareErr := timestamp.Parse(token); bareErr == nil {
			ts, err = bare, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("jeton illisible : %w", err)
	}
	switch ts.HashAlgorithm {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return nil, fmt.Errorf("algorithme d'empreinte refusé : %v", ts.HashAlgorithm)
	}
	h := ts.HashAlgorithm.New()
	if _, err := io.Copy(h, document); err != nil {
		return nil, err
	}
	if !bytes.Equal(h.Sum(nil), ts.HashedMessage) {
		return nil, errors.New("le jeton ne porte pas sur ce fichier (empreinte différente : fichier modifié ou autre document)")
	}
	p7, err := pkcs7.Parse(ts.RawToken)
	if err != nil {
		return nil, fmt.Errorf("jeton illisible : %w", err)
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return nil, errors.New("le jeton doit porter un seul signataire et son certificat (demande avec certReq)")
	}
	if !slices.Contains(signer.ExtKeyUsage, x509.ExtKeyUsageTimeStamping) {
		return nil, fmt.Errorf("le certificat signataire %q n'est pas un certificat d'horodatage", signer.Subject)
	}
	intermediates := x509.NewCertPool()
	for _, c := range p7.Certificates {
		intermediates.AddCert(c)
	}
	if roots == nil {
		return nil, errors.New("aucune autorité de confiance fournie")
	}
	if err := p7.VerifyWithOpts(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   ts.Time,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return nil, fmt.Errorf("signature ou chaîne de confiance invalide : %w", err)
	}
	return &Proof{Time: ts.Time.UTC(), Accuracy: ts.Accuracy, Signer: signer.Subject.String(), Serial: ts.SerialNumber.String()}, nil
}
