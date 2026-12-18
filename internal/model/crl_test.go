// internal/model/crl_test.go
package model

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// testCA crée un certificat d'autorité autosigné.
func testCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	x, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return x, key, ParseCertificate(der)
}

func TestParseCRL(t *testing.T) {
	issuer, key, cert := testCA(t, "CORP-CA")
	_, _, other := testCA(t, "CORP-CA") // même sujet, autre clé
	this := time.Date(2026, 12, 11, 7, 0, 0, 0, time.UTC)
	next := this.Add(8 * 24 * time.Hour)
	publish := this.Add(7 * 24 * time.Hour)
	pubDER, err := asn1.Marshal(publish)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(0x2A), ThisUpdate: this, NextUpdate: next,
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(7), RevocationTime: this}},
		ExtraExtensions:           []pkix.Extension{{Id: oidNextCRLPublish, Value: pubDER}},
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}

	c := ParseCRL(der, CRLKindBase, []Certificate{other, cert})
	if c.ParseError != "" {
		t.Fatal(c.ParseError)
	}
	if c.Kind != CRLKindBase || c.Number != "2A" || c.Entries != 1 || c.Issuer != "CN=CORP-CA" {
		t.Errorf("CRL décodée %+v", c)
	}
	if !c.ThisUpdate.Equal(this) || !c.NextUpdate.Equal(next) || c.NextPublish == nil || !c.NextPublish.Equal(publish) {
		t.Errorf("dates %v %v %v", c.ThisUpdate, c.NextUpdate, c.NextPublish)
	}
	if c.IssuerCertSHA1 != cert.SHA1 || !c.IssuerNotAfter.Equal(issuer.NotAfter) {
		t.Errorf("émetteur %q, attendu %q (la clé homonyme ne doit pas vérifier)", c.IssuerCertSHA1, cert.SHA1)
	}

	// Sans le bon certificat : décodée mais non vérifiée.
	if c := ParseCRL(der, CRLKindBase, []Certificate{other}); c.IssuerCertSHA1 != "" || c.ParseError != "" {
		t.Errorf("signature vérifiée par une autre clé : %+v", c)
	}
	// DER invalide.
	if c := ParseCRL([]byte("pas une CRL, assez long"), CRLKindBase, nil); c.ParseError == "" {
		t.Error("erreur de décodage attendue")
	}
}

func TestParseDeltaCRL(t *testing.T) {
	issuer, key, cert := testCA(t, "CORP-CA")
	base, err := asn1.Marshal(big.NewInt(5))
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(6), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(24 * time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: oidDeltaCRLIndicator, Critical: true, Value: base}},
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	c := ParseCRL(der, CRLKindBase, []Certificate{cert})
	if c.Kind != CRLKindDelta || c.NextPublish != nil || c.IssuerCertSHA1 == "" {
		t.Errorf("CRL delta %+v", c)
	}
}
