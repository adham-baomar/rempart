// internal/enrich/hygiene_test.go
package enrich

import (
	"testing"
	"time"
)

func TestOSSupportEnd(t *testing.T) {
	for _, tc := range []struct{ name, version, want string }{
		{"Windows Server 2003", "5.2 (3790)", "2015-07-14"},
		{"Windows Server 2008 R2 Standard", "6.1 (7601)", "2020-01-14"},
		{"Windows Server 2012 R2 Datacenter", "6.3 (9600)", "2023-10-10"},
		{"Windows Server 2016 Standard", "10.0 (14393)", "2027-01-12"},
		{"Windows Server 2022 Standard", "10.0 (20348)", "2031-10-14"},
		{"Windows Server 2025 Datacenter", "10.0 (26100)", "2034-11-14"},
		{"Windows 7 Professionnel", "6.1 (7601)", "2020-01-14"},
		{"Windows 10 Pro", "10.0 (19045)", "2025-10-14"},
		{"Windows 10 Enterprise LTSC 2019", "10.0 (17763)", "2029-01-09"},
		{"Windows 10 Entreprise LTSC", "10.0 (19044)", "2027-01-12"},
		{"Windows 10 IoT Enterprise LTSC", "10.0 (19044)", "2032-01-13"},
		{"Windows 11 Pro", "10.0 (26100)", "2026-10-13"},
		{"Windows 11 Entreprise", "10.0 (26100)", "2027-10-12"},
		{"Windows 11 Pro", "10.0 (99999)", ""},
		{"Windows Server 2022 Standard", "", ""},
		{"Samba", "4.19", ""},
	} {
		if got := osSupportEnd(tc.name, tc.version); got != tc.want {
			t.Errorf("%s %s : %q, attendu %q", tc.name, tc.version, got, tc.want)
		}
	}
	day := func(s string) time.Time { d, _ := time.Parse("2006-01-02 15:04", s); return d }
	if unsupportedAt("2027-01-12", day("2027-01-12 23:00")) {
		t.Error("le dernier jour de support compte comme supporté")
	}
	if !unsupportedAt("2027-01-12", day("2027-01-13 01:00")) {
		t.Error("le lendemain doit être hors support")
	}
	if unsupportedAt("", day("2030-01-01 00:00")) {
		t.Error("date inconnue : jamais hors support")
	}
}

func TestDescriptionHasSecret(t *testing.T) {
	for _, s := range []string{
		"mdp : Azerty123!", "Password=Welcome2024", "Mot de passe initial : Bienvenue1", "pwd Str0ng!Pass",
		"compte de sauvegarde (pass: hunter2)", "the password is Summer2026", "MDP:soleil", "svc sql - mdp Sql#2019x",
	} {
		if !descriptionHasSecret(s) {
			t.Errorf("non détecté : %q", s)
		}
	}
	for _, s := range []string{
		"", "Compte de service SQL", "Password never expires", "password: never", "Mot de passe : voir coffre",
		"mdp changé le 12/03/2026", "pwd: 2026-03-12", "Gestion des mots de passe", "Password policy exception (ticket 4521)",
		"Bypass: VPN01", "Mot de passe dans KeePass",
	} {
		if descriptionHasSecret(s) {
			t.Errorf("faux positif : %q", s)
		}
	}
}
