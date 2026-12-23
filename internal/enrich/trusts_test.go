// internal/enrich/trusts_test.go

package enrich

import (
	"slices"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func TestEnrichTrusts(t *testing.T) {
	old := collectNow.AddDate(-2, 0, 0)
	recent := collectNow.Add(-72 * time.Hour)
	in := []model.Trust{
		{Object: model.Object{DN: "CN=forest.test", WhenChanged: &recent}, Partner: "forest.test",
			Direction: 3, Type: model.TrustTypeUplevel, Attributes: model.TrustForestTransitive,
			EncryptionTypes: 24, EncryptionTypesSet: true},
		{Object: model.Object{DN: "CN=sidhist.test", WhenChanged: &old}, Partner: "sidhist.test",
			Direction: model.TrustDirectionOutbound, Type: model.TrustTypeUplevel,
			Attributes: model.TrustForestTransitive | model.TrustTreatAsExternal | model.TrustCrossOrganizationEnableTGTDeleg},
		{Partner: "external.test", Direction: model.TrustDirectionOutbound, Type: model.TrustTypeUplevel,
			Attributes: model.TrustNonTransitive, EncryptionTypes: 4, EncryptionTypesSet: true},
		{Partner: "quarantined.test", Direction: model.TrustDirectionOutbound, Type: model.TrustTypeDownlevel,
			Attributes: model.TrustNonTransitive | model.TrustQuarantinedDomain | model.TrustUsesRC4Encryption},
		{Partner: "child.corp.test", Direction: 3, Type: model.TrustTypeUplevel, Attributes: model.TrustWithinForest},
		{Partner: "EXAMPLE.ORG", Direction: model.TrustDirectionInbound, Type: model.TrustTypeMIT, Attributes: model.TrustNonTransitive},
	}
	got := enrichTrusts(in, collectNow)
	byName := map[string]Trust{}
	for _, tr := range got {
		byName[tr.Partner] = tr
	}
	check := func(name string, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s : %+v", name, byName[name])
		}
	}
	f := byName["forest.test"]
	check("forest.test", f.Kind == "forêt" && f.Direction == "bidirectionnelle" && f.SIDFiltering && !f.SIDHistoryEnabled &&
		f.AES && !f.RC4Only && f.ChangedDays == 3 && f.Transitive)
	s := byName["sidhist.test"]
	check("sidhist.test", s.Direction == "sortante" && s.SIDHistoryEnabled && !s.SIDFiltering && s.TGTDelegation &&
		!s.AES && !s.RC4Only && s.ChangedDays >= 730)
	e := byName["external.test"]
	check("external.test", e.Kind == "externe" && e.External && !e.SIDFiltering && e.RC4Only && !e.Transitive && e.ChangedDays == -1)
	q := byName["quarantined.test"]
	check("quarantined.test", q.External && q.SIDFiltering && q.RC4Only)
	c := byName["child.corp.test"]
	check("child.corp.test", c.Kind == "intra-forêt" && c.WithinForest && !c.External && !c.SIDFiltering)
	m := byName["EXAMPLE.ORG"]
	check("EXAMPLE.ORG", m.Kind == "MIT" && m.MIT && !m.External && m.Direction == "entrante")
}

func TestDangerousSIDHistory(t *testing.T) {
	snap := testSnapshot(t)
	other := winsec.MustParseSIDString("S-1-5-21-9-9-9")
	snap.Users[0].SIDHistory = []winsec.SID{
		sidDA,               // SID du domaine audité : dangereux
		other.WithRID(519),  // RID bien connu d'un autre domaine : dangereux
		other.WithRID(1500), // compte migré : normal
		winsec.MustParseSIDString("S-1-5-32-548"), // Account Operators : dangereux
	}
	r := Build(snap, collectNow)
	var acc Account
	for _, a := range r.Accounts {
		if a.SAMAccountName == snap.Users[0].SAMAccountName {
			acc = a
		}
	}
	if acc.SIDHistoryCount != 4 || len(acc.SIDHistory) != 4 {
		t.Fatalf("historique : %+v", acc.SIDHistory)
	}
	if len(acc.DangerousSIDHistory) != 3 || !slices.Contains(acc.DangerousSIDHistory, "Domain Admins ("+sidDA.String()+")") {
		t.Errorf("SID dangereux : %v", acc.DangerousSIDHistory)
	}
	for _, d := range acc.DangerousSIDHistory {
		if d == other.WithRID(1500).String() {
			t.Errorf("SID de compte migré signalé : %v", acc.DangerousSIDHistory)
		}
	}
}
