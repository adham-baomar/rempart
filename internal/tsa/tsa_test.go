package tsa

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

func cert(t *testing.T, name string, parent *x509.Certificate, parentKey crypto.Signer, eku []x509.ExtKeyUsage) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: eku}
	if parent == nil {
		c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		parent, parentKey = c, key
	} else {
		c.KeyUsage = x509.KeyUsageDigitalSignature
	}
	der, err := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return out, key
}

func respond(t *testing.T, request []byte, signer *x509.Certificate, key crypto.Signer) []byte {
	t.Helper()
	req, err := timestamp.ParseRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	ts := timestamp.Timestamp{HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage,
		Time: time.Now().UTC(), Policy: []int{1, 2, 3}, AddTSACertificate: req.Certificates}
	out, err := ts.CreateResponseWithOpts(signer, key, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerify(t *testing.T) {
	root, rootKey := cert(t, "Racine", nil, nil, nil)
	other, _ := cert(t, "Autre racine", nil, nil, nil)
	signer, key := cert(t, "Horodatage", root, rootKey, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping})
	wrong, wrongKey := cert(t, "Serveur web", root, rootKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	roots, others := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	others.AddCert(other)

	document := []byte("rapport d'audit")
	request, err := Request(bytes.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	token := respond(t, request, signer, key)
	proof, err := Verify(token, bytes.NewReader(document), roots)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(proof.Time) > time.Minute || !strings.Contains(proof.Signer, "Horodatage") {
		t.Errorf("preuve : %+v", proof)
	}
	tampered := bytes.Clone(token)
	tampered[len(tampered)-5] ^= 0xff
	for name, c := range map[string]struct {
		token, document []byte
		roots           *x509.CertPool
		want            string
	}{
		"fichier modifié":   {token, []byte("rapport modifié"), roots, "empreinte différente"},
		"autre racine":      {token, document, others, "chaîne de confiance"},
		"sans racine":       {token, document, nil, "aucune autorité"},
		"mauvais usage":     {respond(t, request, wrong, wrongKey), document, roots, ""},
		"signature altérée": {tampered, document, roots, ""},
		"octets au hasard":  {[]byte("bonjour"), document, roots, "illisible"},
	} {
		if _, err := Verify(c.token, bytes.NewReader(c.document), c.roots); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s : %v", name, err)
		}
	}
}
