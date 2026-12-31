// internal/simulate/adcs_test.go
package simulate_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/simulate"
	"github.com/adham-baomar/rempart/internal/winsec"
)

const pks = "CN=Public Key Services,CN=Services,CN=Configuration," + base

// esc1Snapshot : le snapshot de base, plus deux modèles ESC1 ouverts à
// Domain Users, publiés par une autorité d'entreprise.
func esc1Snapshot(t *testing.T) *model.Snapshot {
	snap := snapshot(t)
	enroll := winsec.ACE{Type: winsec.ACETypeAccessAllowedObject, Mask: winsec.RightDSControlAccess,
		ObjectFlags: winsec.ACEObjectTypePresent, ObjectType: winsec.RightCertificateEnrollment, SID: sidDU}
	tpl := func(name string) model.CertTemplate {
		return model.CertTemplate{
			Object: model.Object{DN: "CN=" + name + ",CN=Certificate Templates," + pks, Name: name,
				SecurityDescriptor: sd(t, sidDA, enroll)},
			SchemaVersion: 2, CertificateNameFlag: model.CertNameEnrolleeSuppliesSubject,
			ApplicationPolicies: []string{model.EKUClientAuth},
		}
	}
	ca := model.ParseCertificate([]byte("certificat de test"))
	snap.ADCS = &model.ADCS{
		Installed: true,
		Templates: []model.CertTemplate{tpl("VPN"), tpl("Wifi")},
		EnrollmentServices: []model.EnrollmentService{{
			Object: model.Object{DN: "CN=CA,CN=Enrollment Services," + pks, Name: "CA", SecurityDescriptor: sd(t, sidDA)},
			CAName: "CA", Templates: []string{"VPN", "Wifi"},
			Certificates: []model.Certificate{ca},
		}},
		// Sans NTAuth, les chemins AD CS seraient conditionnels.
		NTAuth: &model.CAObject{Object: model.Object{DN: "CN=NTAuthCertificates," + pks}, Certificates: []model.Certificate{ca}},
	}
	snap.Meta.Sources = []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPADCS, model.SourceLDAPContainers}
	return snap
}

func TestSuggestCoupeLesCheminsADCS(t *testing.T) {
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.NewEngine(loaded)
	if err != nil {
		t.Fatal(err)
	}
	analyze := func(s *model.Snapshot) (*enrich.Result, *report.Report) {
		er := enrich.Build(s, now)
		return er, report.BuildWith(s, engine.Run(s, er), "test", now, nil, "")
	}

	// Le rapport dit sur quel objet le pas AD CS se coupe.
	er, _ := analyze(esc1Snapshot(t))
	ap := report.AttackPathsOf(er)
	if ap == nil {
		t.Fatal("aucun chemin")
	}
	var cutOn string
	for _, p := range ap.Paths {
		for _, h := range p.Chain {
			if h.Technique == "adcs" {
				cutOn = h.CutOn
			}
		}
	}
	if !strings.HasPrefix(cutOn, "CN=VPN,") && !strings.HasPrefix(cutOn, "CN=Wifi,") {
		t.Fatalf("cut_on = %q, modèle attendu", cutOn)
	}

	// Les deux modèles sont proposés tour à tour, puis plus aucun chemin AD CS.
	plan := simulate.Suggest(esc1Snapshot(t), 10, analyze)
	var flags []string
	for _, s := range plan.Steps {
		if strings.Contains(s.Flag, "CN=Certificate Templates") {
			flags = append(flags, s.Flag)
		}
	}
	if len(flags) != 2 || !slices.ContainsFunc(flags, func(f string) bool { return strings.Contains(f, `"Domain Users>CN=VPN,`) }) {
		t.Errorf("coupures AD CS proposées : %v", flags)
	}
	for _, p := range plan.Remaining {
		if strings.Contains(strings.Join(p.Steps, " "), "ESC1") {
			t.Errorf("chemin AD CS restant : %v", p.Steps)
		}
	}
}
