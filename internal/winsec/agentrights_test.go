// internal/winsec/agentrights_test.go

package winsec

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestEnrollmentAgentRightsRoundTrip(t *testing.T) {
	agents := MustParseSIDString("S-1-5-21-1-2-3-1105")
	in := []AgentRestriction{
		{Allow: true, Agent: MustParseSIDString("S-1-5-11"), Targets: []SID{MustParseSIDString("S-1-1-0")}},
		{Allow: true, Agent: agents, Targets: []SID{MustParseSIDString("S-1-5-21-1-2-3-513"), MustParseSIDString("S-1-5-21-1-2-3-1200")}, Template: "Utilisateur-Carte"},
		{Allow: false, Agent: agents, Targets: []SID{MustParseSIDString("S-1-5-21-1-2-3-512")}, Template: "Utilisateur-Carte"},
	}
	raw, err := MarshalEnrollmentAgentRights(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseEnrollmentAgentRights(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("%d restrictions, %d attendues", len(out), len(in))
	}
	for i := range in {
		a, b := in[i], out[i]
		if a.Allow != b.Allow || !a.Agent.Equal(b.Agent) || a.Template != b.Template || len(a.Targets) != len(b.Targets) {
			t.Fatalf("restriction %d : %+v, attendu %+v", i, b, a)
		}
		for j := range a.Targets {
			if !a.Targets[j].Equal(b.Targets[j]) {
				t.Fatalf("restriction %d, cible %d : %v", i, j, b.Targets[j])
			}
		}
	}
	if !out[0].AllTemplates() || out[1].AllTemplates() {
		t.Fatal("AllTemplates")
	}
}

// Données d'application construites à la main, octet par octet, comme les
// écrit certsrv.msc : 1 cible (Everyone), modèle « User », NUL, remplissage.
func TestEnrollmentAgentApplicationDataHand(t *testing.T) {
	data := []byte{1, 0, 0, 0}                                // 1 cible
	data = append(data, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0)   // S-1-1-0
	data = append(data, 'U', 0, 's', 0, 'e', 0, 'r', 0, 0, 0) // « User » + NUL
	data = append(data, 0, 0)                                 // remplissage
	targets, tpl, err := parseAgentApplicationData(data)
	if err != nil || len(targets) != 1 || targets[0].String() != "S-1-1-0" || tpl != "User" {
		t.Fatalf("cibles %v, modèle %q, erreur %v", targets, tpl, err)
	}
	// Modèle « <All> » : traité comme tous les modèles.
	all := append([]byte{0, 0, 0, 0}, '<', 0, 'A', 0, 'l', 0, 'l', 0, '>', 0, 0, 0)
	if _, tpl, err := parseAgentApplicationData(all); err != nil || tpl != "" {
		t.Fatalf("<All> : %q, %v", tpl, err)
	}
	// Données absentes : aucune cible, tous les modèles.
	if targets, tpl, err := parseAgentApplicationData(nil); err != nil || len(targets) != 0 || tpl != "" {
		t.Fatalf("vide : %v %q %v", targets, tpl, err)
	}
}

func TestEnrollmentAgentRightsErrors(t *testing.T) {
	if rs, err := ParseEnrollmentAgentRights(nil); rs != nil || err != nil {
		t.Fatalf("valeur vide : %v %v", rs, err)
	}
	if _, err := ParseEnrollmentAgentRights([]byte{1, 2, 3}); err == nil {
		t.Fatal("descripteur tronqué accepté")
	}
	huge := binary.LittleEndian.AppendUint32(nil, 0xFFFFFFFF)
	if _, _, err := parseAgentApplicationData(huge); !errors.Is(err, ErrInvalidAgentRights) {
		t.Fatalf("nombre de cibles démesuré : %v", err)
	}
	truncated := append(binary.LittleEndian.AppendUint32(nil, 1), 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0)
	if _, _, err := parseAgentApplicationData(truncated); !errors.Is(err, ErrInvalidAgentRights) {
		t.Fatalf("SID tronqué : %v", err)
	}
}

func FuzzParseEnrollmentAgentRights(f *testing.F) {
	raw, _ := MarshalEnrollmentAgentRights([]AgentRestriction{{Allow: true, Agent: MustParseSIDString("S-1-5-11"), Targets: []SID{MustParseSIDString("S-1-1-0")}, Template: "User"}})
	f.Add(raw)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseEnrollmentAgentRights(b)
	})
}
