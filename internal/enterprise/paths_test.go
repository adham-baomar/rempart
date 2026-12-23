// internal/enterprise/paths_test.go
package enterprise

import (
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

var (
	sidA = winsec.MustParseSIDString("S-1-5-21-1-1-1")
	sidB = winsec.MustParseSIDString("S-1-5-21-2-2-2")
)

func principal(dn, name string, sid winsec.SID) model.Principal {
	return model.Principal{Object: model.Object{DN: dn, Name: name}, SID: sid, SAMAccountName: name}
}

// fullControl donne à trustee le contrôle total de l'objet.
func fullControl(t *testing.T, owner, trustee winsec.SID) []byte {
	b, err := (&winsec.SecurityDescriptor{Revision: 1, Control: 0x8004, Owner: &owner, Group: &owner,
		DACL: &winsec.ACL{Revision: 2, ACEs: []winsec.ACE{{Type: winsec.ACETypeAccessAllowed, Mask: winsec.DSGenericAll, SID: trustee}}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type forests struct {
	a, b *model.Snapshot
}

// twoForests : B approuve A. Dans A, jdupont est membre de GG-Support ; svc est
// un compte ordinaire. Dans B, adm est administrateur du domaine.
func twoForests(t *testing.T, attrs uint32) forests {
	snapshot := func(dns, base string, sid winsec.SID) *model.Snapshot {
		admins := sid.WithRID(512)
		return &model.Snapshot{SchemaVersion: model.SchemaVersion,
			Meta:   model.Meta{Sources: []string{model.SourceLDAP, model.SourceLDAPSD}},
			Domain: model.Domain{Object: model.Object{DN: base}, DNSName: dns, SID: sid},
			Users: []model.User{{Principal: principal("CN=adm,"+base, "adm", sid.WithRID(1100)),
				Account: model.Account{Enabled: true}}},
			Groups: []model.Group{{Principal: principal("CN=Domain Admins,"+base, "Domain Admins", admins),
				Scope: "global", Security: true, Members: []string{"CN=adm," + base}}},
		}
	}
	a := snapshot("a.test", "DC=a,DC=test", sidA)
	b := snapshot("b.test", "DC=b,DC=test", sidB)
	a.Users = append(a.Users,
		model.User{Principal: principal("CN=jdupont,DC=a,DC=test", "jdupont", sidA.WithRID(1101)), Account: model.Account{Enabled: true}},
		model.User{Principal: principal("CN=svc,DC=a,DC=test", "svc", sidA.WithRID(1102)), Account: model.Account{Enabled: true}})
	a.Groups = append(a.Groups, model.Group{Principal: principal("CN=GG-Support,DC=a,DC=test", "GG-Support", sidA.WithRID(1200)),
		Scope: "global", Security: true, Members: []string{"CN=jdupont,DC=a,DC=test"}})
	// B porte l'approbation sortante : il approuve A.
	b.Trusts = []model.Trust{forestTrust("a.test", sidA.String(), model.TrustDirectionOutbound, attrs)}
	return forests{a, b}
}

func fsp(sid winsec.SID) string {
	return "CN=" + sid.String() + ",CN=ForeignSecurityPrincipals,DC=b,DC=test"
}

func (f forests) build(t *testing.T) *Report {
	input := func(s *model.Snapshot) ForestInput {
		return ForestInput{Root: s.Domain.DNSName, Score: 50, Domains: []DomainInput{{Snap: s, Er: enrich.Build(s, time.Now())}}}
	}
	r, err := Build([]ForestInput{input(f.a), input(f.b)}, "t", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func findings(r *Report, id string) []Finding {
	var out []Finding
	for _, f := range r.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

// Un groupe de A est administrateur de B : ses membres atteignent le Tier 0 de B.
func TestCrossForestGroupMembers(t *testing.T) {
	f := twoForests(t, 0)
	f.b.Groups[0].Members = append(f.b.Groups[0].Members, fsp(sidA.WithRID(1200)))
	got := findings(f.build(t), "RMP-ENT-004")
	if len(got) != 1 || got[0].Severity != "critical" || !strings.Contains(got[0].Message, "GG-Support (forêt a.test) est dans le Tier 0 de b.test") ||
		!strings.Contains(got[0].Message, "membres du groupe : jdupont") {
		t.Fatalf("%+v", got)
	}
}

// Un compte de A a un droit sur un administrateur de B : chemin ; authentification
// sélective : conditionnel ; sans approbation vers A : rien.
func TestCrossForestRights(t *testing.T) {
	build := func(attrs uint32) (forests, *Report) {
		f := twoForests(t, attrs)
		f.b.Users[0].SecurityDescriptor = fullControl(t, sidB.WithRID(512), sidA.WithRID(1102))
		return f, f.build(t)
	}
	_, r := build(0)
	got := findings(r, "RMP-ENT-004")
	if len(got) != 1 || got[0].Severity != "critical" || !strings.Contains(got[0].Message, "svc (forêt a.test) atteint le Tier 0 de b.test : ") {
		t.Fatalf("%+v", got)
	}
	_, r = build(model.TrustCrossOrganization)
	if got := findings(r, "RMP-ENT-004"); len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Message, "sélective") {
		t.Errorf("sélective : %+v", got)
	}
	f, _ := build(0)
	f.b.Trusts[0].Direction = model.TrustDirectionInbound
	if got := findings(f.build(t), "RMP-ENT-004"); len(got) != 0 {
		t.Errorf("approbation entrante : %+v", got)
	}
}

// Un utilisateur de A directement administrateur de B relève de RMP-ENT-003
// seul ; s'il est contrôlé par un compte ordinaire de A, le chemin est rapporté.
func TestCrossForestDirectMember(t *testing.T) {
	f := twoForests(t, 0)
	f.b.Groups[0].Members = append(f.b.Groups[0].Members, fsp(sidA.WithRID(1102)))
	if got := findings(f.build(t), "RMP-ENT-004"); len(got) != 0 {
		t.Errorf("doublon de ENT-003 : %+v", got)
	}
	f.a.Users[2].SecurityDescriptor = fullControl(t, sidA.WithRID(512), sidA.WithRID(1101))
	got := findings(f.build(t), "RMP-ENT-004")
	if len(got) != 1 || !strings.Contains(got[0].Message, "contrôlé aussi par : jdupont : ") {
		t.Fatalf("%+v", got)
	}
}

// Historique des SID accepté depuis une forêt exposée.
func TestCrossForestSIDHistory(t *testing.T) {
	f := twoForests(t, model.TrustTreatAsExternal)
	f.b.Groups = append(f.b.Groups, model.Group{Principal: principal("CN=Ops,DC=b,DC=test", "Ops", sidB.WithRID(1300)),
		Scope: "global", Security: true})
	f.b.Groups[0].Members = append(f.b.Groups[0].Members, "CN=Ops,DC=b,DC=test")
	if got := findings(f.build(t), "RMP-ENT-005"); len(got) != 0 {
		t.Errorf("forêt A non exposée : %+v", got)
	}
	f.a.Users[0].SecurityDescriptor = fullControl(t, sidA.WithRID(512), sidA.WithRID(1101))
	got := findings(f.build(t), "RMP-ENT-005")
	if len(got) != 1 || !strings.Contains(got[0].Message, "Ops") || !strings.Contains(got[0].Message, "jdupont") {
		t.Fatalf("%+v", got)
	}
	f.b.Trusts[0].Attributes = model.TrustForestTransitive
	if got := findings(f.build(t), "RMP-ENT-005"); len(got) != 0 {
		t.Errorf("filtrage actif : %+v", got)
	}
}
