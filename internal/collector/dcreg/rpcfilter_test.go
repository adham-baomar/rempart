package dcreg

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

// Filtres réels relevés sur un DC Windows Server (netsh rpc filter), coupés
// avant le descripteur de sécurité.
func loadFilter(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/filter-" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRPCFilterReal(t *testing.T) {
	w := CoercionInterfaces()
	const dfs = "4fc742e0-4a10-11cf-8273-00aa004ae673"
	cases := []struct {
		file, key, action string
		conds             int
		token             bool
		iface             string
	}{
		{"265a", "{837b265a-fb09-11f1-9461-005056a5f7f1}", model.RPCFilterPermit, 2, true, dfs},
		{"265b", "{837b265b-fb09-11f1-9461-005056a5f7f1}", model.RPCFilterBlock, 1, false, dfs},
		{"2658", "{837b2658-fb09-11f1-9461-005056a5f7f1}", model.RPCFilterBlock, 1, false, "c681d488-d850-11d0-8c52-00c04fd90f7e"},
	}
	for _, c := range cases {
		f, ok := ParseRPCFilter(c.key, loadFilter(t, c.file), w)
		if !ok || f.Action != c.action || f.Conditions != c.conds || f.UserToken != c.token || len(f.Interfaces) != 1 || f.Interfaces[0] != c.iface {
			t.Errorf("%s : %+v ok=%v", c.file, f, ok)
		}
		if f.Key != strings.Trim(c.key, "{}") {
			t.Errorf("%s : clé %q", c.file, f.Key)
		}
	}
}

func TestParseRPCFilterRejects(t *testing.T) {
	w := CoercionInterfaces()
	good := loadFilter(t, "265b")
	if _, ok := ParseRPCFilter("k", nil, w); ok {
		t.Error("valeur vide")
	}
	if _, ok := ParseRPCFilter("k", good[:40], w); ok {
		t.Error("valeur tronquée")
	}
	// Action inconnue : ignorée plutôt que prise pour une protection.
	bad := append([]byte(nil), good...)
	i := strings.Index(string(bad), string(guidLayerRPCUM)) + 16 + 16 + 8 + 8
	bad[i], bad[i+1] = 0x05, 0x10
	if _, ok := ParseRPCFilter("k", bad, w); ok {
		t.Error("action inconnue")
	}
	// Autre interface que celles surveillées : aucune interface retenue.
	f, ok := ParseRPCFilter("k", good, []string{"12345678-1234-1234-1234-123456789abc"})
	if !ok || len(f.Interfaces) != 0 {
		t.Errorf("interface non surveillée : %+v", f)
	}
}
