// internal/enrich/batch_test.go
//
// Champs ajoutés pour le lot de règles n°1 : drapeaux UAC nommés, délégation
// contrainte vers un DC, principaux RBCD, Protected Users, membres bien connus
// des groupes, collection accounts, domaine, ESC2 et ESC13, certificat des
// autorités.
package enrich

import (
	"slices"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestEnrichBatchFields(t *testing.T) {
	snap := testSnapshot(t)
	sidPU := dom.WithRID(ridProtectedUsers)
	sidWeb := dom.WithRID(1300)
	created := collectNow.AddDate(0, 0, -100)

	// Administrator : Protected Users, pré-authentification désactivée, RBCD
	// accordée à WEB01$ et à un SID inconnu.
	snap.Groups = append(snap.Groups, group("Protected Users", sidPU, dn("Administrator")))
	adm := &snap.Users[1]
	adm.UserAccountControl = model.UACDontReqPreauth | model.UACDontExpirePassword
	adm.WhenCreated = &created
	adm.AllowedToActOnBehalf = sd(t, sidBA, allow(sidWeb, winsec.DSGenericAll), allow(dom.WithRID(4242), winsec.DSGenericAll))

	// alice : délégation contrainte vers le DC (nom court, avec port) et un serveur web.
	alice := &snap.Users[0]
	alice.UserAccountControl = model.UACTrustedToAuthForDelegation | model.UACUseDESKeyOnly
	alice.AllowedToDelegateTo = []string{"HTTP/web01.corp.test", "ldap/DC01:389/corp.test"}
	// svc_pki : délégation vers un serveur ordinaire uniquement, RBCD illisible.
	snap.Users[2].AllowedToDelegateTo = []string{"cifs/web01.corp.test"}
	snap.Users[2].AllowedToActOnBehalf = []byte{1, 2}

	snap.Computers = []model.Computer{
		{
			Principal:   model.Principal{Object: model.Object{DN: "CN=DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
			Account:     model.Account{UserAccountControl: model.UACServerTrustAccount | model.UACTrustedForDelegation, PrimaryGroupID: 516, Enabled: true},
			DNSHostName: "dc01.corp.test",
		},
		{
			Principal:   model.Principal{Object: model.Object{DN: "CN=WEB01"}, SID: sidWeb, SAMAccountName: "WEB01$"},
			Account:     model.Account{UserAccountControl: model.UACTrustedForDelegation, PrimaryGroupID: 515, Enabled: true},
			DNSHostName: "web01.corp.test",
		},
	}
	// Pré-Windows 2000 : ANONYMOUS LOGON en principal étranger.
	for i := range snap.Groups {
		if snap.Groups[i].SID.Equal(sidPreW2K) {
			snap.Groups[i].Members = append(snap.Groups[i].Members, "CN=S-1-5-7,CN=ForeignSecurityPrincipals,DC=corp,DC=test")
		}
	}
	// Domaine et politique.
	snap.Domain.MachineAccountQuota = 10
	snap.Domain.DomainFunctionalLevel = 7
	snap.Domain.PasswordPolicy = model.PasswordPolicy{MinLength: 8, MaxAge: 42 * 24 * time.Hour,
		Properties: model.PwdPropComplex | model.PwdPropStoreCleartext, LockoutDuration: 30 * time.Minute}
	// AD CS : stratégie d'émission liée à Domain Admins, modèle tout usage.
	snap.ADCS.IssuancePolicies = []model.IssuancePolicy{
		{OID: "1.3.6.1.4.1.311.21.8.1.2", GroupLink: dn("Domain Admins")},
		{OID: "1.3.6.1.4.1.311.21.8.1.3"},
	}
	snap.ADCS.Templates[0].IssuancePolicies = []string{"1.3.6.1.4.1.311.21.8.1.2", "1.3.6.1.4.1.311.21.8.1.3"}
	snap.ADCS.Templates[1].ApplicationPolicies = []string{model.EKUAnyPurpose}
	snap.ADCS.EnrollmentServices[0].Certificates[0].PublicKeyAlgorithm = "RSA"
	snap.ADCS.EnrollmentServices[0].Certificates[0].PublicKeyBits = 2048
	snap.ADCS.EnrollmentServices[0].Certificates[0].SignatureAlgorithm = "SHA1-RSA"

	r := Build(snap, collectNow)
	acc := map[string]Account{}
	for _, a := range r.Accounts {
		acc[a.SAMAccountName] = a
	}
	if len(r.Accounts) != 5 || r.Accounts[0].SAMAccountName != "Administrator" {
		t.Fatalf("accounts : %d, %v", len(r.Accounts), r.Accounts[0].SAMAccountName)
	}

	a := acc["Administrator"]
	if !a.ProtectedUsers || !a.PreauthNotRequired || !a.PasswordNeverExpires || a.CreatedDays != 100 ||
		!a.HasRBCD || !slices.Equal(a.RBCDPrincipals, []string{dom.WithRID(4242).String(), "WEB01$"}) || a.Kind != AccountUser {
		t.Errorf("Administrator : %+v", a)
	}
	a = acc["alice"]
	if !a.DelegatesToDC || !a.ProtocolTransition || !a.DESOnly || a.ProtectedUsers || a.CreatedDays != -1 || a.PrimaryGroupID != 513 {
		t.Errorf("alice : %+v", a)
	}
	a = acc["svc_pki"]
	if a.DelegatesToDC || len(a.RBCDPrincipals) != 1 || a.RBCDPrincipals[0][:1] != "(" {
		t.Errorf("svc_pki : %+v", a)
	}
	if dc := acc["DC01$"]; !dc.DomainController || dc.Kind != AccountComputer || !dc.UnconstrainedDelegation {
		t.Errorf("DC01$ : %+v", dc)
	}
	if web := acc["WEB01$"]; web.DomainController || !web.UnconstrainedDelegation || web.Privileged {
		t.Errorf("WEB01$ : %+v", web)
	}

	for _, g := range r.Groups {
		if g.SID == sidPreW2K.String() &&
			(!slices.Equal(g.WellKnownMemberSIDs, []string{"S-1-5-11", "S-1-5-7"}) || len(g.WellKnownMembers) != 2) {
			t.Errorf("Pré-Windows 2000 : %+v", g)
		}
	}

	if len(r.Domains) != 1 {
		t.Fatalf("domains : %d", len(r.Domains))
	}
	d := r.Domains[0]
	if d.Name != "corp.test" || d.MachineAccountQuota != 10 || d.MinPasswordLength != 8 || d.MaxPasswordAgeDays != 42 ||
		!d.Complexity || !d.ReversibleEncryption || d.LockoutThreshold != 0 || d.LockoutDurationMin != 30 || d.DomainFunctionalLevel != 7 {
		t.Errorf("domaine : %+v", d)
	}

	esc13 := findTemplate(t, r, "ESC1Direct")
	if !slices.Equal(esc13.LinkedGroups, []string{"Domain Admins"}) || esc13.AnyPurpose {
		t.Errorf("ESC13 : %+v", esc13.LinkedGroups)
	}
	if esc2 := findTemplate(t, r, "ESC1Nested"); !esc2.AnyPurpose || len(esc2.LinkedGroups) != 0 {
		t.Errorf("ESC2 : %+v", esc2)
	}
	ca := r.Authorities[0]
	if ca.CertificateKeyAlgorithm != "RSA" || ca.CertificateKeyBits != 2048 || ca.CertificateSignature != "SHA1-RSA" {
		t.Errorf("autorité : %+v", ca)
	}
}

func TestDCNamesMatch(t *testing.T) {
	n := newDCNames([]model.Computer{{
		Principal:   model.Principal{SAMAccountName: "DC01$"},
		Account:     model.Account{UserAccountControl: model.UACServerTrustAccount},
		DNSHostName: "DC01.corp.test",
	}})
	for spn, want := range map[string]bool{
		"ldap/dc01.corp.test":           true,
		"cifs/DC01":                     true,
		"ldap/dc01.corp.test:389":       true,
		"ldap/dc01.corp.test/corp.test": true,
		"HTTP/dc01x.corp.test":          false,
		"invalide":                      false,
	} {
		if got := n.match(spn); got != want {
			t.Errorf("%s : %v, attendu %v", spn, got, want)
		}
	}
}
