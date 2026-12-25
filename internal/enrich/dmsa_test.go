// internal/enrich/dmsa_test.go
package enrich

import (
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestForgedPasswordDate(t *testing.T) {
	at := func(y int) *time.Time { d := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC); return &d }
	cases := []struct {
		name         string
		lastSet      *time.Time
		meta         *model.PasswordMetadata
		read, forged bool
	}{
		{"réécrite", at(2026), &model.PasswordMetadata{PwdLastSetChanged: at(2026), UnicodePwdChanged: at(2019)}, true, true},
		{"vrai changement", at(2026), &model.PasswordMetadata{PwdLastSetChanged: at(2026), UnicodePwdChanged: at(2026)}, true, false},
		{"à changer à la prochaine ouverture", nil, &model.PasswordMetadata{PwdLastSetChanged: at(2026), UnicodePwdChanged: at(2019)}, true, false},
		{"non lue", at(2026), nil, false, false},
		{"incomplète", at(2026), &model.PasswordMetadata{PwdLastSetChanged: at(2026)}, false, false},
	}
	for _, c := range cases {
		var u User
		markForgedPasswordDate(&u, model.User{Account: model.Account{PwdLastSet: c.lastSet}, PasswordMetadata: c.meta})
		if u.PwdMetadataRead != c.read || u.PwdDateForged != c.forged {
			t.Errorf("%s : lue=%v réécrite=%v", c.name, u.PwdMetadataRead, u.PwdDateForged)
		}
	}
}

func TestSuccessions(t *testing.T) {
	users := []User{
		{Account: Account{SAMAccountName: "adm", DistinguishedName: "CN=Adm,DC=corp", Privileged: true}},
		{Account: Account{SAMAccountName: "evil$"}, MSAKind: "dmsa"},
		{Account: Account{SAMAccountName: "ext$"}, MSAKind: "dmsa"},
	}
	snap := &model.Snapshot{Users: []model.User{{}, {PrecededByDN: "cn=adm,dc=corp"}, {PrecededByDN: "CN=x,DC=autre"}}}
	markSuccessions(snap, users, nil)
	if users[1].Supersedes != "adm" || !users[1].SupersedesPrivileged {
		t.Errorf("%+v", users[1])
	}
	if users[2].Supersedes != "CN=x,DC=autre" || users[2].SupersedesPrivileged || users[0].Supersedes != "" {
		t.Errorf("%+v", users)
	}
}

func TestHas2025DC(t *testing.T) {
	c := func(v string, dc bool) []Computer {
		return []Computer{{Account: Account{Enabled: true, DomainController: dc}, OperatingSystemVersion: v}}
	}
	if !has2025DC(c("10.0 (26100)", true)) || has2025DC(c("10.0 (20348)", true)) || has2025DC(c("10.0 (26100)", false)) {
		t.Error("détection des DC 2025")
	}
}
