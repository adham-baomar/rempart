// internal/report/attackpaths_test.go
package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/schemas"
)

func attackResult() *enrich.Result {
	hop := func(from, to, kind, via, tech string, cond bool) enrich.PathHop {
		return enrich.PathHop{From: from, To: to, Kind: kind, Via: via, Tech: tech, Conditional: cond}
	}
	return &enrich.Result{
		ControlPaths: []enrich.ControlPath{
			{Name: "Helpdesk", SourceSID: "S-1", SourceKind: "group", Target: "Administrator", Length: 1,
				Chain: []enrich.PathHop{hop("Helpdesk", "Administrator", "rights", "ForceChangePassword", "", false)}},
			{Name: "svc_web", SourceSID: "S-2", SourceKind: "user", Target: "Domain Admins", Length: 3,
				Chain: []enrich.PathHop{hop("svc_web", "IT", "member", "", "", false), hop("IT", "PKI", "rights", "AddMember", "", false),
					hop("PKI", "Domain Admins", "member", "", "", false)}},
		},
		AttackPaths: []enrich.ControlPath{
			// Plus court que le chemin ACL de svc_web : il le remplace.
			{Name: "svc_web", SourceSID: "S-2", SourceKind: "user", Target: "corp.test", Length: 1, Techniques: []string{"adcs"},
				Chain: []enrich.PathHop{hop("svc_web", "corp.test", "rights", "ESC1 (modèle VPN)", "adcs", false)}},
			{Name: "APP01$", SourceSID: "S-3", SourceKind: "computer", Target: "DC01$", Length: 1, Techniques: []string{"unconstrained"},
				Conditional: true, ConditionalNotes: []string{"coercition non testée"},
				Chain: []enrich.PathHop{hop("APP01$", "DC01$", "rights", "délégation non contrainte", "unconstrained", true)}},
			// Le principal a déjà un chemin certain : le chemin conditionnel est écarté.
			{Name: "Helpdesk", SourceSID: "S-1", SourceKind: "group", Target: "DC01$", Length: 1, Techniques: []string{"rbcd"},
				Conditional: true, Chain: []enrich.PathHop{hop("Helpdesk", "DC01$", "rights", "RBCD", "rbcd", true)}},
		},
	}
}

func TestAttackPathsOf(t *testing.T) {
	if AttackPathsOf(&enrich.Result{}) != nil || AttackPathsOf(nil) != nil {
		t.Error("sans chemin : section absente")
	}
	ap := AttackPathsOf(attackResult())
	if ap.Total != 3 || ap.Certain != 2 || ap.Conditional != 1 || ap.MinHops != 1 ||
		ap.ByHops["1"] != 3 || ap.ByHops["3"] != 0 || ap.ByTechnique["adcs"] != 1 || ap.ByTechnique["acl"] != 1 ||
		ap.ByTechnique["unconstrained"] != 1 {
		t.Fatalf("synthèse : %+v", ap)
	}
	// Certains d'abord, puis conditionnels.
	if len(ap.Paths) != 3 || ap.Paths[2].Source != "APP01$" || !ap.Paths[2].Conditional || ap.Paths[2].Conditions[0] != "coercition non testée" {
		t.Errorf("chemins : %+v", ap.Paths)
	}
	if ap.Paths[1].Source != "svc_web" || ap.Paths[1].Chain[0].Technique != "adcs" {
		t.Errorf("svc_web : %+v", ap.Paths[1])
	}
	if got := strings.Join(ap.HopKeys(), ","); got != "1" {
		t.Errorf("HopKeys %q", got)
	}
}

func TestAttackPathsTruncated(t *testing.T) {
	er := &enrich.Result{}
	for i := 0; i < MaxReportedPaths+7; i++ {
		er.ControlPaths = append(er.ControlPaths, enrich.ControlPath{Name: "u" + string(rune('A'+i%26)) + strings.Repeat("x", i),
			SourceSID: "S-" + strings.Repeat("9", i+1), Length: 2})
	}
	ap := AttackPathsOf(er)
	if ap.Total != MaxReportedPaths+7 || len(ap.Paths) != MaxReportedPaths || ap.Truncated != 7 {
		t.Errorf("total %d, détaillés %d, tronqués %d", ap.Total, len(ap.Paths), ap.Truncated)
	}
}

func TestAttackPathsJSONSchemaAndHTML(t *testing.T) {
	rep := sample(t)
	rep.AttackPaths = AttackPathsOf(attackResult())
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	schemaDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.ReportSchema))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AddResource(schemas.ReportSchemaURL, schemaDoc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(schemas.ReportSchemaURL)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(doc); err != nil {
		t.Fatalf("chemins non conformes au schéma : %v", err)
	}
	h := renderHTML(t, rep)
	for _, want := range []string{"Chemins d'attaque vers le Tier 0", "ESC1 (modèle VPN)", "délégation non contrainte",
		"coercition non testée", "conditionnel", "Chemin le plus court"} {
		if !strings.Contains(h, want) {
			t.Errorf("HTML sans %q", want)
		}
	}
	// Sans chemin : pas de section.
	if h := renderHTML(t, sample(t)); strings.Contains(h, "Chemins d'attaque") {
		t.Error("section présente sans chemin")
	}
}
