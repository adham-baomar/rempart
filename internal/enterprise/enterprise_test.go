package enterprise

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/adham-baomar/rempart/internal/enrich"
	"github.com/adham-baomar/rempart/internal/model"
	"github.com/adham-baomar/rempart/internal/winsec"
)

func dom(dns, sid string, trusts ...model.Trust) DomainInput {
	return DomainInput{Snap: &model.Snapshot{Domain: model.Domain{DNSName: dns, SID: winsec.MustParseSIDString(sid)}, Trusts: trusts}}
}

func forestTrust(partner, sid string, dir uint32, attrs uint32) model.Trust {
	return model.Trust{Partner: partner, SID: sid, Direction: dir, Attributes: attrs | model.TrustForestTransitive}
}

func has(r *Report, id string) *Finding {
	for i := range r.Findings {
		if r.Findings[i].ID == id {
			return &r.Findings[i]
		}
	}
	return nil
}

func TestWeakPartnerAndUnaudited(t *testing.T) {
	a := ForestInput{Root: "a.test", Score: 80, Level: 4, Weakest: "a.test", Domains: []DomainInput{
		dom("a.test", "S-1-5-21-1-1-1",
			forestTrust("b.test", "S-1-5-21-2-2-2", model.TrustDirectionOutbound|model.TrustDirectionInbound, 0),
			forestTrust("ghost.test", "", model.TrustDirectionOutbound, 0)),
	}}
	b := ForestInput{Root: "b.test", Score: 40, Level: 2, Weakest: "b.test", Domains: []DomainInput{dom("b.test", "S-1-5-21-2-2-2")}}
	r, err := Build([]ForestInput{a, b}, "test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r.Weakest != "b.test" {
		t.Errorf("maillon faible = %s", r.Weakest)
	}
	if len(r.Links) != 2 {
		t.Fatalf("liens : %+v", r.Links)
	}
	if f := has(r, "RMP-ENT-002"); f == nil || !strings.Contains(f.Message, "40 points de moins") {
		t.Errorf("ENT-002 : %+v", f)
	}
	if f := has(r, "RMP-ENT-001"); f == nil || !strings.Contains(f.Message, "ghost.test") {
		t.Errorf("ENT-001 : %+v", f)
	}
}

func TestStrongerPartnerNotFlagged(t *testing.T) {
	a := ForestInput{Root: "a.test", Score: 40, Domains: []DomainInput{
		dom("a.test", "S-1-5-21-1-1-1", forestTrust("b.test", "", model.TrustDirectionOutbound, 0))}}
	b := ForestInput{Root: "b.test", Score: 90, Domains: []DomainInput{dom("b.test", "S-1-5-21-2-2-2")}}
	r, _ := Build([]ForestInput{a, b}, "test", time.Now())
	if has(r, "RMP-ENT-002") != nil || has(r, "RMP-ENT-001") != nil {
		t.Errorf("faux constat : %+v", r.Findings)
	}
	// Une approbation entrante seule n'expose pas la forêt qui la porte.
	a.Score, b.Score = 90, 40
	a.Domains = []DomainInput{dom("a.test", "S-1-5-21-1-1-1", forestTrust("b.test", "", model.TrustDirectionInbound, 0))}
	r, _ = Build([]ForestInput{a, b}, "test", time.Now())
	if has(r, "RMP-ENT-002") != nil {
		t.Errorf("approbation entrante signalée : %+v", r.Findings)
	}
}

func TestSIDFilteredAndWithinForestIgnored(t *testing.T) {
	a := ForestInput{Root: "a.test", Score: 50, Domains: []DomainInput{
		dom("a.test", "S-1-5-21-1-1-1",
			forestTrust("b.test", "", model.TrustDirectionOutbound, model.TrustTreatAsExternal),
			model.Trust{Partner: "child.a.test", Direction: 3, Attributes: model.TrustWithinForest})}}
	b := ForestInput{Root: "b.test", Score: 50, Domains: []DomainInput{dom("b.test", "S-1-5-21-2-2-2")}}
	r, _ := Build([]ForestInput{a, b}, "test", time.Now())
	if len(r.Links) != 1 || r.Links[0].SIDFiltered {
		t.Errorf("liens : %+v", r.Links)
	}
}

func TestMemberAcrossForests(t *testing.T) {
	a := ForestInput{Root: "a.test", Score: 70, Domains: []DomainInput{dom("a.test", "S-1-5-21-1-1-1")}}
	a.Domains[0].Er = &enrich.Result{ExternalTier0Members: []enrich.ForeignMember{
		{Group: "Admins du domaine", Member: "svc-b", MemberSID: "S-1-5-21-2-2-2-1105", Enabled: true},
		{Group: "Admins du domaine", Member: "off", MemberSID: "S-1-5-21-2-2-2-1106", Enabled: false},
		{Group: "Admins du domaine", Member: "autre", MemberSID: "S-1-5-21-9-9-9-1107", Enabled: true},
	}}
	b := ForestInput{Root: "b.test", Score: 70, Domains: []DomainInput{dom("b.test", "S-1-5-21-2-2-2")}}
	r, _ := Build([]ForestInput{a, b}, "test", time.Now())
	n := 0
	for _, f := range r.Findings {
		if f.ID == "RMP-ENT-003" {
			n++
			if !strings.Contains(f.Message, "svc-b") || !strings.Contains(f.Message, "b.test") {
				t.Errorf("message : %s", f.Message)
			}
		}
	}
	if n != 1 {
		t.Errorf("ENT-003 : %d constat(s), 1 attendu (compte désactivé et SID inconnu ignorés)", n)
	}
}

func TestDuplicatesRejected(t *testing.T) {
	a := ForestInput{Root: "a.test", Domains: []DomainInput{dom("a.test", "S-1-5-21-1-1-1")}}
	if _, err := Build([]ForestInput{a, a}, "t", time.Now()); err == nil {
		t.Error("forêt en double acceptée")
	}
	b := ForestInput{Root: "b.test", Domains: []DomainInput{dom("a.test", "S-1-5-21-1-1-1")}}
	if _, err := Build([]ForestInput{a, b}, "t", time.Now()); err == nil {
		t.Error("domaine en double acceptée")
	}
	if _, err := Build(nil, "t", time.Now()); err == nil {
		t.Error("aucune forêt acceptée")
	}
}

func TestOutputs(t *testing.T) {
	a := ForestInput{Root: "a.test", Score: 80, Domains: []DomainInput{
		dom("a.test", "S-1-5-21-1-1-1", forestTrust("ghost.test", "", model.TrustDirectionOutbound, 0))}}
	r, _ := Build([]ForestInput{a}, "t", time.Now())
	var j, h, x bytes.Buffer
	if err := r.WriteJSON(&j); err != nil || !strings.Contains(j.String(), `"kind": "enterprise"`) {
		t.Errorf("json : %v", err)
	}
	if err := r.WriteHTML(&h); err != nil || !strings.Contains(h.String(), "non auditée") {
		t.Errorf("html : %v", err)
	}
	r.WriteText(&x)
	if !strings.Contains(x.String(), "RMP-ENT-001") {
		t.Errorf("texte : %s", x.String())
	}
}
