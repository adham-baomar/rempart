// internal/enrich/agentrights_test.go

package enrich

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// TestAgentRestrictions vérifie le blocage d'ESC3 par les restrictions d'agents
// d'inscription de l'autorité (EnrollmentAgentRights).
func TestAgentRestrictions(t *testing.T) {
	everyone := winsec.MustParseSIDString("S-1-1-0")
	au := winsec.MustParseSIDString("S-1-5-11")
	r := func(allow bool, agent winsec.SID, tpl string, targets ...winsec.SID) winsec.AgentRestriction {
		return winsec.AgentRestriction{Allow: allow, Agent: agent, Template: tpl, Targets: targets}
	}
	cases := []struct {
		name     string
		rules    []winsec.AgentRestriction
		raw      []byte // remplace rules si non nil
		registry bool   // registre lu
		blocked  bool
		open     string // extrait attendu dans OpenAgentRules
		warn     bool
	}{
		{name: "aucune restriction", registry: true},
		{name: "registre non lu", rules: []winsec.AgentRestriction{r(true, sidPKIOps, "", everyone)}},
		{name: "agents nommés seulement", registry: true, blocked: true,
			rules: []winsec.AgentRestriction{r(true, sidPKIOps, "", everyone)}},
		{name: "Everyone vers Everyone", registry: true,
			rules: []winsec.AgentRestriction{r(true, everyone, "", everyone)}, open: "Everyone -> Everyone (tous les modèles)"},
		{name: "Domain Users vers Domain Admins", registry: true,
			rules: []winsec.AgentRestriction{r(true, sidDU, "User", sidDA)}, open: "Domain Users -> Domain Admins (User)"},
		{name: "agent ouvert, cible non privilégiée", registry: true, blocked: true,
			rules: []winsec.AgentRestriction{r(true, au, "", sidAlice)}},
		{name: "groupe contenant Domain Users comme agent", registry: true,
			rules: []winsec.AgentRestriction{r(true, sidStaff, "", sidAdmin)}, open: "All Staff -> Administrator"},
		{name: "autorisation annulée par un refus", registry: true, blocked: true,
			rules: []winsec.AgentRestriction{r(false, au, "User", sidDU), r(true, au, "User", sidDU)}},
		{name: "refus sur un autre modèle", registry: true,
			rules: []winsec.AgentRestriction{r(false, au, "Machine", sidDU), r(true, au, "User", sidDU)}, open: "Authenticated Users -> Domain Users (User)"},
		{name: "valeur illisible", registry: true, raw: []byte{1, 0, 4, 0x80, 0xFF}, warn: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			snap := testSnapshot(t)
			snap.Groups = append(snap.Groups, group("PKI Ops", sidPKIOps))
			raw := c.raw
			if raw == nil && c.rules != nil {
				var err error
				if raw, err = winsec.MarshalEnrollmentAgentRights(c.rules); err != nil {
					t.Fatal(err)
				}
			}
			reg := &model.CARegistry{
				Security:              sd(t, sidBA, allow(sidBA, winsec.AccessMask(model.CAManageCA))),
				EnrollmentAgentRights: raw,
			}
			if !c.registry {
				reg.Error = "accès refusé"
			}
			snap.ADCS.EnrollmentServices[0].Registry = reg
			res := Build(snap, collectNow)
			a := res.Authorities[0]
			if a.AgentAbuseBlocked != c.blocked {
				t.Errorf("AgentAbuseBlocked = %v, attendu %v (règles %v)", a.AgentAbuseBlocked, c.blocked, a.OpenAgentRules)
			}
			if c.open != "" && !strings.Contains(strings.Join(a.OpenAgentRules, " | "), c.open) {
				t.Errorf("OpenAgentRules = %v, attendu %q", a.OpenAgentRules, c.open)
			}
			if c.open == "" && len(a.OpenAgentRules) != 0 {
				t.Errorf("OpenAgentRules inattendues : %v", a.OpenAgentRules)
			}
			if c.registry && !a.RegistryRead {
				t.Error("registre non lu")
			}
			hasWarn := strings.Contains(strings.Join(res.Warnings, " | "), "agents d'inscription")
			if hasWarn != c.warn {
				t.Errorf("avertissement = %v, attendu %v : %v", hasWarn, c.warn, res.Warnings)
			}
			for _, tpl := range res.Templates {
				if tpl.AgentRestricted != c.blocked {
					t.Fatalf("modèle %s : AgentRestricted = %v, attendu %v", tpl.Name, tpl.AgentRestricted, c.blocked)
				}
			}
		})
	}
}
