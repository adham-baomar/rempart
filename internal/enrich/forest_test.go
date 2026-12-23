// internal/enrich/forest_test.go
//
// Forêt de deux domaines, simulée :
//
//	corp.local (racine, CORP)
//	├── Domain Admins : Administrator, FSP d'une forêt approuvée (S-1-5-21-900-900-900-1234)
//	├── Enterprise Admins : Administrator, adm-ea
//	├── Schema Admins : Administrator
//	├── Administrators : Domain Admins, Enterprise Admins, EMEA\adm-emea (anomalie)
//	└── helpdesk (compte ordinaire)
//	emea.corp.local (enfant, EMEA)
//	├── Domain Admins : adm-emea, CORP\helpdesk (anomalie) ; CORP\Domain Admins y a
//	│   le contrôle total (anomalie : administrateurs d'un autre domaine)
//	└── Administrators : Domain Admins, CORP\Enterprise Admins (appartenance par défaut)
package enrich

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

var (
	rootSID  = winsec.MustParseSIDString("S-1-5-21-100-100-100")
	childSID = winsec.MustParseSIDString("S-1-5-21-200-200-200")
	extSID   = "S-1-5-21-900-900-900-1234"
)

const (
	rootDN  = "DC=corp,DC=local"
	childDN = "DC=emea,DC=corp,DC=local"
)

func fUser(base, name string, sid winsec.SID) model.User {
	return model.User{
		Principal: model.Principal{Object: model.Object{DN: "CN=" + name + ",CN=Users," + base, Name: name}, SID: sid, SAMAccountName: name},
		Account:   model.Account{PrimaryGroupID: 513, Enabled: true},
	}
}

func fGroup(base, container, name string, sid winsec.SID, members ...string) model.Group {
	return model.Group{
		Principal: model.Principal{Object: model.Object{DN: "CN=" + name + ",CN=" + container + "," + base, Name: name}, SID: sid, SAMAccountName: name},
		Members:   members,
	}
}

func forestDomains() []model.ForestDomain {
	return []model.ForestDomain{
		{DNSName: "corp.local", NetBIOSName: "CORP", DN: rootDN, Root: true, TreeRoot: true},
		{DNSName: "emea.corp.local", NetBIOSName: "EMEA", DN: childDN, Parent: "corp.local"},
	}
}

func forestSnapshot(dns, netbios, base string, sid winsec.SID) *model.Snapshot {
	return &model.Snapshot{
		Meta: model.Meta{Sources: []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPForest}},
		Domain: model.Domain{Object: model.Object{DN: base}, DNSName: dns, NetBIOSName: netbios, SID: sid,
			ForestDNSName: "corp.local"},
		Forest: &model.Forest{RootDomain: "corp.local", Domains: forestDomains()},
	}
}

func testForest(t *testing.T) *model.ForestBundle {
	t.Helper()
	root := forestSnapshot("corp.local", "CORP", rootDN, rootSID)
	adm := fUser(rootDN, "Administrator", rootSID.WithRID(500))
	ea := fUser(rootDN, "adm-ea", rootSID.WithRID(1105))
	help := fUser(rootDN, "helpdesk", rootSID.WithRID(1106))
	root.Users = []model.User{adm, ea, help}
	rootDA := fGroup(rootDN, "Users", "Domain Admins", rootSID.WithRID(512), adm.DN,
		"CN="+extSID+",CN=ForeignSecurityPrincipals,"+rootDN)
	rootEA := fGroup(rootDN, "Users", "Enterprise Admins", rootSID.WithRID(519), adm.DN, ea.DN)
	rootSA := fGroup(rootDN, "Users", "Schema Admins", rootSID.WithRID(518), adm.DN)
	rootBA := fGroup(rootDN, "Builtin", "Administrators", winsec.MustParseSIDString("S-1-5-32-544"),
		rootDA.DN, rootEA.DN, "CN=adm-emea,CN=Users,"+childDN)
	root.Groups = []model.Group{rootDA, rootEA, rootSA, rootBA}

	child := forestSnapshot("emea.corp.local", "EMEA", childDN, childSID)
	admEmea := fUser(childDN, "adm-emea", childSID.WithRID(1105))
	child.Users = []model.User{fUser(childDN, "Administrator", childSID.WithRID(500)), admEmea}
	childDA := fGroup(childDN, "Users", "Domain Admins", childSID.WithRID(512), admEmea.DN, help.DN)
	childDA.SecurityDescriptor = sd(t, childSID.WithRID(512),
		allow(childSID.WithRID(512), winsec.DSGenericAll),
		allow(rootSID.WithRID(512), winsec.DSGenericAll))
	childBA := fGroup(childDN, "Builtin", "Administrators", winsec.MustParseSIDString("S-1-5-32-544"),
		childDA.DN, rootEA.DN)
	child.Groups = []model.Group{childDA, childBA}

	return &model.ForestBundle{Kind: model.KindForest,
		Forest:  model.Forest{RootDomain: "corp.local", Domains: forestDomains()},
		Domains: []*model.Snapshot{root, child}}
}

func memberNames(ms []ForeignMember) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Name)
	}
	return out
}

func TestForestRootDomain(t *testing.T) {
	b := testForest(t)
	ctx := NewForestContext(b)
	r := BuildWith(b.Domains[0], time.Now(), Options{Forest: ctx})

	if why := r.Unavailable["forest_tier0_members"]; why != "" {
		t.Fatalf("membres de la forêt non évalués : %s", why)
	}
	if got := memberNames(r.ExternalTier0Members); !slices.Equal(got, []string{"Domain Admins / " + extSID}) {
		t.Errorf("membres externes : %v", got)
	}
	ext := r.ExternalTier0Members[0]
	if ext.Origin != OriginExternal || ext.MemberDomain != "S-1-5-21-900-900-900" {
		t.Errorf("membre externe : %+v", ext)
	}
	if got := memberNames(r.ForestTier0Members); !slices.Equal(got, []string{`Administrators / EMEA\adm-emea`}) {
		t.Fatalf("membres de la forêt : %v", got)
	}
	m := r.ForestTier0Members[0]
	if m.ForestAdmin || !m.HomePrivileged || m.MemberDomain != "emea.corp.local" || m.MemberKind != KindUser {
		t.Errorf("adm-emea : %+v", m)
	}

	if len(r.ForestAdminGroups) != 2 {
		t.Fatalf("groupes d'administration de la forêt : %+v", r.ForestAdminGroups)
	}
	eaG, saG := r.ForestAdminGroups[0], r.ForestAdminGroups[1]
	if eaG.RID != 519 || eaG.Count != 1 || !slices.Equal(eaG.Members, []string{"adm-ea"}) {
		t.Errorf("Enterprise Admins : %+v", eaG)
	}
	if saG.RID != 518 || saG.Count != 0 {
		t.Errorf("Schema Admins : %+v", saG)
	}
	if r.Examined["external_tier0_members"] == 0 {
		t.Error("aucun groupe Tier 0 examiné")
	}
}

func TestForestChildDomain(t *testing.T) {
	b := testForest(t)
	r := BuildWith(b.Domains[1], time.Now(), Options{Forest: NewForestContext(b)})

	if len(r.ForestAdminGroups) != 0 {
		t.Errorf("Enterprise Admins évalué hors du domaine racine : %+v", r.ForestAdminGroups)
	}
	got := map[string]ForeignMember{}
	for _, m := range r.ForestTier0Members {
		got[m.Name] = m
	}
	if m, ok := got[`Administrators / CORP\Enterprise Admins`]; !ok || !m.ForestAdmin || m.MemberKind != KindGroup {
		t.Errorf("Enterprise Admins de la racine : %+v (%v)", m, ok)
	}
	if m, ok := got[`Domain Admins / CORP\helpdesk`]; !ok || m.ForestAdmin || m.HomePrivileged {
		t.Errorf("helpdesk de la racine : %+v (%v)", m, ok)
	}
	if len(got) != 2 {
		t.Errorf("membres de la forêt : %v", memberNames(r.ForestTier0Members))
	}

	// Enterprise Admins de la racine : Tier 0 dans l'enfant.
	if p := r.Directory.Lookup(rootSID.WithRID(519)); !p.Privileged || p.Domain != "corp.local" {
		t.Errorf("Enterprise Admins vu de l'enfant : %+v", p)
	}

	// Domain Admins de la racine contrôle Domain Admins de l'enfant.
	var foreign []ControlPath
	for _, p := range r.ControlPaths {
		if p.SourceForeignAdmin {
			foreign = append(foreign, p)
		}
	}
	if len(foreign) != 1 || foreign[0].SourceDomain != "corp.local" || !strings.Contains(foreign[0].Name, "Domain Admins") {
		t.Fatalf("chemins depuis un administrateur d'un autre domaine : %+v", foreign)
	}
}

// Sans collecte de forêt, les membres venus des autres domaines ne sont pas
// évalués ; les principaux externes (FSP) le restent.
func TestForestWithoutContext(t *testing.T) {
	b := testForest(t)
	r := BuildWith(b.Domains[0], time.Now(), Options{})
	if r.Unavailable["forest_tier0_members"] == "" {
		t.Error("membres de la forêt évalués sans collecte de forêt")
	}
	if len(r.ExternalTier0Members) != 1 {
		t.Errorf("membres externes : %v", memberNames(r.ExternalTier0Members))
	}

	// Forêt d'un seul domaine (cas du lab) : évaluable, rien à signaler.
	single := forestSnapshot("corp.local", "CORP", rootDN, rootSID)
	single.Forest.Domains = single.Forest.Domains[:1]
	single.Groups = []model.Group{fGroup(rootDN, "Users", "Domain Admins", rootSID.WithRID(512))}
	rs := BuildWith(single, time.Now(), Options{})
	if why := rs.Unavailable["forest_tier0_members"]; why != "" {
		t.Errorf("forêt d'un domaine non évaluée : %s", why)
	}
	if len(rs.ForestTier0Members)+len(rs.ExternalTier0Members) != 0 {
		t.Errorf("membres signalés sur une forêt d'un domaine : %+v %+v", rs.ForestTier0Members, rs.ExternalTier0Members)
	}
}

// Une forêt dont un domaine n'a pas été collecté reste non évaluée.
func TestForestIncomplete(t *testing.T) {
	b := testForest(t)
	b.Domains = b.Domains[:1]
	r := BuildWith(b.Domains[0], time.Now(), Options{Forest: NewForestContext(b)})
	if !strings.Contains(r.Unavailable["forest_tier0_members"], "pas été collectés") {
		t.Errorf("raison : %q", r.Unavailable["forest_tier0_members"])
	}
}
