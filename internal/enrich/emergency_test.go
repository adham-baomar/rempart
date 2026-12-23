// internal/enrich/emergency_test.go
package enrich

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func TestApplyEmergency(t *testing.T) {
	snap := &model.Snapshot{Domain: model.Domain{DNSName: "security.local", NetBIOSName: "SECURITY"}}
	user := func(name string, rid uint32, privileged bool, f func(*User)) User {
		u := User{Account: Account{SAMAccountName: name, RID: rid, Privileged: privileged, Enabled: true,
			PasswordAgeDays: 100, LastLogonDays: 200, NotDelegated: true}}
		if f != nil {
			f(&u)
		}
		return u
	}
	users := []User{
		user("Administrateur", 500, true, func(u *User) { u.NotDelegated = false }),
		user("brk-glass-t0", 1105, true, func(u *User) { u.LastLogonDays, u.RC4Allowed = 3, true }),
		user("brk-sealed", 1106, true, nil),
		user("alice", 1107, false, nil),
		user("adm-t0", 1108, true, nil),
	}
	warnings := applyEmergency(snap, users, []string{"brk-glass-t0", `SECURITY\brk-sealed`, "alice", "absent", `OTHER\x`}, false)

	got := map[string]User{}
	for _, u := range users {
		got[u.SAMAccountName] = u
	}
	if a := got["Administrateur"]; !a.Emergency || a.EmergencySource != "RID 500" || len(a.EmergencyGaps) != 1 ||
		!strings.HasPrefix(a.EmergencyGaps[0], "délégation possible") {
		t.Errorf("RID 500 : %+v", a.UserEmergency)
	}
	b := got["brk-glass-t0"]
	if !b.Emergency || b.EmergencySource != "déclaré (--emergency-account)" || len(b.EmergencyGaps) != 2 ||
		!strings.Contains(b.EmergencyGaps[0], "utilisé il y a 3 jour(s)") || b.EmergencyGaps[1] != "RC4 ou DES accepté pour Kerberos" {
		t.Errorf("brk-glass-t0 : %+v", b.UserEmergency)
	}
	if s := got["brk-sealed"]; !s.Emergency || len(s.EmergencyGaps) != 0 {
		t.Errorf("brk-sealed (qualifié) : %+v", s.UserEmergency)
	}
	if got["alice"].Emergency || got["adm-t0"].Emergency || got["adm-t0"].EmergencyGaps == nil {
		t.Error("alice (non privilégiée) et adm-t0 (non déclaré) ne sont pas des comptes de secours")
	}
	want := []string{
		`compte de secours déclaré "alice" non privilégié : ignoré`,
		`compte de secours déclaré "absent" introuvable dans security.local`,
	}
	if !slices.Equal(warnings, want) {
		t.Errorf("avertissements %q, attendus %q", warnings, want)
	}

	// Collecte de forêt : un nom non qualifié absent peut venir d'un autre domaine.
	if w := applyEmergency(snap, users, []string{"absent", `security.local\absent2`}, true); len(w) != 1 || !strings.Contains(w[0], "absent2") {
		t.Errorf("forêt : %q", w)
	}
}

func TestEmergencyGapsPassword(t *testing.T) {
	u := &User{Account: Account{PasswordAgeDays: 400, LastLogonDays: -1, NotDelegated: true, ServicePrincipalNames: []string{"a/b"}, PreauthNotRequired: true}}
	gaps := emergencyGaps(u)
	want := []string{"mot de passe de 400 jour(s), plus de 365", "1 SPN (Kerberoasting)", "pré-authentification Kerberos désactivée"}
	if !slices.Equal(gaps, want) {
		t.Errorf("écarts %q, attendus %q", gaps, want)
	}
}
