// internal/model/adcs_test.go
package model

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func TestCertTemplateHelpers(t *testing.T) {
	cases := []struct {
		name string
		tpl  CertTemplate
		auth bool
		ekus int
	}{
		{"v1 : pKIExtendedKeyUsage", CertTemplate{SchemaVersion: 1, ExtendedKeyUsage: []string{EKUServerAuth},
			ApplicationPolicies: []string{EKUClientAuth}}, false, 1},
		{"v2 : stratégies d'application", CertTemplate{SchemaVersion: 2, ExtendedKeyUsage: []string{EKUServerAuth},
			ApplicationPolicies: []string{EKUSmartCardLogon}}, true, 1},
		{"v2 sans stratégie : repli sur l'EKU", CertTemplate{SchemaVersion: 2, ExtendedKeyUsage: []string{EKUPKINITClientAuth}}, true, 1},
		{"aucun EKU : tout usage", CertTemplate{SchemaVersion: 4}, true, 0},
		{"Any Purpose", CertTemplate{SchemaVersion: 1, ExtendedKeyUsage: []string{EKUAnyPurpose}}, true, 1},
	}
	for _, c := range cases {
		if got := c.tpl.AllowsAuthentication(); got != c.auth {
			t.Errorf("%s : authentification %v", c.name, got)
		}
		if got := len(c.tpl.EffectiveEKUs()); got != c.ekus {
			t.Errorf("%s : %d EKU", c.name, got)
		}
	}
	tpl := CertTemplate{
		CertificateNameFlag: CertNameEnrolleeSuppliesSubjectAltName,
		EnrollmentFlag:      EnrollPendAllRequests | EnrollNoSecurityExtension,
	}
	if !tpl.EnrolleeSuppliesSubject() || !tpl.RequiresManagerApproval() || !tpl.NoSecurityExtension() {
		t.Errorf("drapeaux : %+v", tpl)
	}
	if (CertTemplate{}).EnrolleeSuppliesSubject() || (CertTemplate{}).IsEnrollmentAgent() {
		t.Error("modèle vide")
	}
}

func TestParseCertificateRSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(255), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c := ParseCertificate(der)
	if c.PublicKeyBits != 2048 || c.SelfSigned || c.IsCA || c.Issuer != "CN=Root" || c.SerialNumber != "FF" ||
		c.PublicKeyAlgorithm != "RSA" || len(c.SHA256) != 64 {
		t.Errorf("certificat : %+v", c)
	}
	if bad := ParseCertificate([]byte{0x30, 0x00}); bad.ParseError == "" || bad.Subject != "" {
		t.Errorf("DER invalide : %+v", bad)
	}
}
