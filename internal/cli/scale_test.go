// internal/cli/scale_test.go
//
// Garde-fou de performance (v2.0) : la chaîne complète (écriture et relecture du
// snapshot, enrichissement, règles, rapport) doit rester utilisable sur un
// annuaire de plus de 50 000 objets. Mesure de référence de la v2.0 : 83 000
// objets en moins de 3 s, environ 400 Mo de tas. Le budget du test est large
// (la CI exécute « go test -race », 5 à 10 fois plus lent) : il ne détecte
// qu'une régression franche, pas une dérive de quelques pour cent.
//
// RMP_PERF=1 passe à 150 000 objets (mesure manuelle ; le budget est alors
// de 5 minutes).
package cli

import (
	"bytes"
	"fmt"
	"os"
	"testing"
	"time"

	svc "github.com/adham-baomar/rempart/internal/app"
	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/report"
	"github.com/adham-baomar/rempart/internal/rules"
	"github.com/adham-baomar/rempart/internal/winsec"
)

// bigSnapshot construit un domaine de nUsers utilisateurs, nComputers ordinateurs
// et nGroups groupes (chaque utilisateur membre d'un groupe), toutes sources
// déclarées pour que les règles soient réellement évaluées.
func bigSnapshot(nUsers, nComputers, nGroups int) *model.Snapshot {
	dom := winsec.MustParseSIDString("S-1-5-21-1-2-3")
	snap := &model.Snapshot{
		Domain: model.Domain{DNSName: "big.test", SID: dom},
		Meta: model.Meta{Sources: []string{model.SourceLDAP, model.SourceLDAPSD, model.SourceLDAPADCS, model.SourceRPCRegistry,
			model.SourceLDAPTrusts, model.SourceLDAPPSO, model.SourceSMBGPOContent, model.SourceHTTPCA, model.SourceLDAPMSA,
			model.SourceLDAPSchema, model.SourceLDAPForest, model.SourceLDAPAuthN, model.SourceLDAPCDP, model.SourceHTTPPKI,
			model.SourceRPCDCRegistry, model.SourceRPCCoercion, model.SourceLDAPSACL}},
	}
	groups := make([]model.Group, nGroups)
	for g := range groups {
		groups[g] = model.Group{Principal: model.Principal{Object: model.Object{DN: fmt.Sprintf("CN=G%d,OU=Groups,DC=big,DC=test", g)},
			SID: dom.WithRID(uint32(5000 + g)), SAMAccountName: fmt.Sprintf("G%d", g)}, Scope: "global", Security: true}
	}
	for i := 0; i < nUsers; i++ {
		g := i % nGroups
		dn := fmt.Sprintf("CN=U%d,OU=Users,DC=big,DC=test", i)
		snap.Users = append(snap.Users, model.User{
			Principal: model.Principal{Object: model.Object{DN: dn}, SID: dom.WithRID(uint32(10000 + i)),
				SAMAccountName: fmt.Sprintf("U%d", i), MemberOf: []string{groups[g].DN}},
			Account: model.Account{Enabled: true, UserAccountControl: 0x200}})
		groups[g].Members = append(groups[g].Members, dn)
	}
	for i := 0; i < nComputers; i++ {
		snap.Computers = append(snap.Computers, model.Computer{
			Principal: model.Principal{Object: model.Object{DN: fmt.Sprintf("CN=C%d,OU=Computers,DC=big,DC=test", i)},
				SID: dom.WithRID(uint32(1000000 + i)), SAMAccountName: fmt.Sprintf("C%d$", i)},
			Account: model.Account{Enabled: true, UserAccountControl: 0x1000}, OperatingSystem: "Windows Server 2022"})
	}
	snap.Groups = groups
	return snap
}

func TestScaleEndToEnd(t *testing.T) {
	nUsers, nComputers, nGroups, budget := 60000, 20000, 3000, 90*time.Second
	if os.Getenv("RMP_PERF") != "" {
		nUsers, nComputers, nGroups, budget = 110000, 35000, 5000, 5*time.Minute
	}
	start := time.Now()
	snap := bigSnapshot(nUsers, nComputers, nGroups)

	var buf bytes.Buffer
	if err := snap.WriteJSON(&buf, false); err != nil {
		t.Fatal(err)
	}
	back, err := model.ReadSnapshot(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := rules.Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := rules.NewEngine(loaded)
	if err != nil {
		t.Fatal(err)
	}
	a := svc.Analyze(back, engine, enrich.Options{}, nil, false, CurrentBuildInfo().Version)
	var out bytes.Buffer
	if err := a.Report.WriteJSON(&out); err != nil {
		t.Fatal(err)
	}
	var html bytes.Buffer
	if err := a.Report.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	t.Logf("%d objets, snapshot %d Mo, %d règles, durée %v", len(back.Users)+len(back.Computers)+len(back.Groups), buf.Len()>>20, len(a.Findings), elapsed)

	if elapsed > budget {
		t.Errorf("chaîne complète en %v, budget %v : régression de performance", elapsed, budget)
	}
	if len(a.Findings) != len(loaded) {
		t.Errorf("%d constats pour %d règles", len(a.Findings), len(loaded))
	}
	for _, f := range a.Findings {
		if f.Status == rules.StatusError {
			t.Errorf("règle %s en erreur : %s", f.RuleID, f.Reason)
		}
	}
	if report.ReportVersion == 0 || out.Len() == 0 || html.Len() == 0 {
		t.Error("rapport vide")
	}
}
