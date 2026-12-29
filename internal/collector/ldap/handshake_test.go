// internal/collector/ldap/handshake_test.go
package ldap

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// Un serveur qui accepte la connexion puis se tait : le message le dit.
func TestDialExplainsTLSHandshakeTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-done
	}()
	_, err = Dial(context.Background(), Options{Server: l.Addr().String(), DialTimeout: 200 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "connexion TCP ouverte mais négociation TLS non terminée en 200ms") || !strings.Contains(err.Error(), "--dial-timeout") {
		t.Fatalf("erreur : %v", err)
	}
}
