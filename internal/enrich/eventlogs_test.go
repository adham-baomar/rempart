// internal/enrich/eventlogs_test.go
package enrich

import (
	"strings"
	"testing"

	"github.com/adham-baomar/rempart/internal/model"
)

func u32(v uint32) *uint32 { return &v }

func dcSnapshot(reg model.DCRegistry) *model.Snapshot {
	snap := &model.Snapshot{Domain: model.Domain{DNSName: "corp.test", SID: dom},
		Meta: model.Meta{Sources: []string{model.SourceRPCDCRegistry}}}
	snap.Computers = []model.Computer{{
		Principal:   model.Principal{Object: model.Object{DN: "CN=DC01"}, SID: dom.WithRID(1000), SAMAccountName: "DC01$"},
		Account:     model.Account{UserAccountControl: model.UACServerTrustAccount, PrimaryGroupID: 516, Enabled: true},
		DNSHostName: "dc01.corp.test",
	}}
	reg.Account, reg.Host = "DC01$", "dc01.corp.test"
	snap.DCRegistry = []model.DCRegistry{reg}
	return snap
}

func TestDCEventLogs(t *testing.T) {
	// La stratégie (Ko) l'emporte sur le service (octets).
	r := Build(dcSnapshot(model.DCRegistry{LogsRead: true, SecLogMaxSize: u32(20 * 1024 * 1024), SecLogMaxSizePolicy: u32(2 * 1024 * 1024),
		CmdLineAudit: u32(1), ScriptBlockLogging: u32(1), EventForwarding: 2, SecLogRetention: u32(0xFFFFFFFF)}), collectNow)
	if len(r.DCEventLogs) != 1 {
		t.Fatalf("%+v", r.DCEventLogs)
	}
	e := r.DCEventLogs[0]
	if !e.RegistryRead || e.SecLogSizeMB != 2048 || e.SecLogSizeOrigin != "stratégie (GPO)" || !e.CmdLineAudit ||
		!e.ScriptBlockLogging || !e.EventForwarding || e.Subscriptions != 2 || !e.SecLogNeverOverwrite {
		t.Errorf("%+v", e)
	}
	if _, ok := r.Unavailable["dc_event_logs"]; ok {
		t.Error("collection signalée indisponible")
	}

	// Service seul ; rien d'activé.
	r = Build(dcSnapshot(model.DCRegistry{LogsRead: true, SecLogMaxSize: u32(20 * 1024 * 1024)}), collectNow)
	e = r.DCEventLogs[0]
	if e.SecLogSizeMB != 20 || e.SecLogSizeOrigin != "service EventLog" || e.CmdLineAudit || e.ScriptBlockLogging || e.EventForwarding {
		t.Errorf("%+v", e)
	}

	// Taille inconnue : -1, jamais comptée comme petite.
	r = Build(dcSnapshot(model.DCRegistry{LogsRead: true}), collectNow)
	if e = r.DCEventLogs[0]; e.SecLogSizeMB != -1 || e.SecLogSizeOrigin != "non lue" {
		t.Errorf("%+v", e)
	}
}

// Un snapshot sans les valeurs de journalisation : collection non évaluée.
func TestDCEventLogsOldSnapshot(t *testing.T) {
	r := Build(dcSnapshot(model.DCRegistry{LDAPServerIntegrity: u32(2)}), collectNow)
	if e := r.DCEventLogs[0]; e.RegistryRead {
		t.Errorf("registryRead à tort : %+v", e)
	}
	if why := r.Unavailable["dc_event_logs"]; !strings.Contains(why, "relancer la collecte") {
		t.Errorf("indisponibilité : %q", why)
	}
	// Registre illisible.
	r = Build(dcSnapshot(model.DCRegistry{Error: "accès refusé"}), collectNow)
	if r.Unavailable["dc_event_logs"] == "" || r.DCEventLogs[0].RegistryRead {
		t.Errorf("registre illisible : %+v", r.DCEventLogs)
	}
	// Source absente.
	snap := dcSnapshot(model.DCRegistry{})
	snap.Meta.Sources = nil
	if why := Build(snap, collectNow).Unavailable["dc_event_logs"]; !strings.Contains(why, "rpc_dc_registry") {
		t.Errorf("source absente : %q", why)
	}
}
