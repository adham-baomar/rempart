// internal/enrich/identity_test.go
package enrich

import (
	"slices"
	"testing"
)

func TestHiddenSPNs(t *testing.T) {
	got := hiddenSPNs([]string{
		"HTTP/web.corp.test", "MSSQLSvc/sql.corp.test:1433", "HTTP/café.corp.test", "svc/Nom avec espace",
		"HOST/dc\u200B01", "cifs/fs\u200C01\uFEFF", "ldap/a\u00A0b", "http/x\uFE0F", "http/y\u00ADz",
	})
	want := []string{"HOST/dc<U+200B>01", "cifs/fs<U+200C>01<U+FEFF>", "ldap/a<U+00A0>b", "http/x<U+FE0F>", "http/y<U+00AD>z"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, attendu %q", got, want)
	}
}

func TestDelegatesToKrbtgt(t *testing.T) {
	for spn, want := range map[string]bool{
		"krbtgt/CORP.TEST": true, "KRBTGT/corp": true,
		"cifs/krbtgt.corp.test": false, "krbtgt": false, "krbtgtx/corp": false,
	} {
		if got := delegatesToKrbtgt([]string{spn}); got != want {
			t.Errorf("%s : %v", spn, got)
		}
	}
}

func TestUPNCollisions(t *testing.T) {
	u := func(sam, sid, upn string, priv bool) User {
		return User{Account: Account{SAMAccountName: sam, SID: sid, Privileged: priv}, UserPrincipalName: upn}
	}
	users := []User{
		u("admin", "1", "admin@corp.test", true),
		u("mallory", "2", "ADMIN", false),
		u("self", "3", "self", false),
		u("suffixed", "4", "admin@autre.test", false),
		u("trudy", "5", "dc01", false),
		u("bob", "6", "personne", false),
	}
	markUPNCollisions(users, []Computer{{Account: Account{SAMAccountName: "DC01$", SID: "7", Privileged: true}}})
	want := []string{"", "admin", "", "", "DC01$", ""}
	for i, w := range want {
		if users[i].UPNCollision != w {
			t.Errorf("%s : %q, attendu %q", users[i].SAMAccountName, users[i].UPNCollision, w)
		}
	}
	if !users[1].UPNCollisionPrivileged || !users[4].UPNCollisionPrivileged {
		t.Error("cible privilégiée non signalée")
	}
}

func TestBorrowedDCNames(t *testing.T) {
	c := func(sam, host string, dc, rodc bool) Computer {
		return Computer{Account: Account{SAMAccountName: sam, DomainController: dc, ReadOnlyDC: rodc}, DNSHostName: host}
	}
	list := []Computer{
		c("DC01$", "dc01.corp.test", true, false),
		c("RODC$", "rodc.corp.test", false, true),
		c("EVIL$", "DC01.corp.test.", false, false),
		c("EVIL2$", "rodc.corp.test", false, false),
		c("PC01$", "pc01.corp.test", false, false),
		c("PC02$", "pc01.corp.test", false, false), // doublon entre postes : ignoré
		c("VIDE$", "", false, false),
	}
	markBorrowedDCNames(list)
	want := []string{"", "", "DC01$", "RODC$", "", "", ""}
	for i, w := range want {
		if list[i].BorrowedDCName != w {
			t.Errorf("%s : %q, attendu %q", list[i].SAMAccountName, list[i].BorrowedDCName, w)
		}
	}
}
