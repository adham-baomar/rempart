// internal/enrich/patchlevel_test.go
package enrich

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPatchLevel(t *testing.T) {
	table := BuiltinPatchTable()
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		build, ubr int
		status     string
		missing    int
		required   int
	}{
		{20348, 587, PatchOutdated, 8, 6016},
		{20348, 6016, PatchCurrent, 0, 0},
		{20348, 5870, PatchOutdated, 2, 6016},
		{26100, 1, PatchOutdated, 9, 34029},
		{14393, 9999, PatchCurrent, 0, 0},
		{17763, -1, PatchUnknown, 0, 0},
		{25398, 2000, PatchUnknown, 0, 0},
		{9600, 1, PatchUnknown, 0, 0},
		{30000, 1, PatchUnknown, 0, 0},
		{0, 1, PatchUnknown, 0, 0},
	} {
		status, missing, required, reason := table.patchLevel(c.build, c.ubr, now)
		if status != c.status || len(missing) != c.missing || required != c.required || reason == "" || missing == nil {
			t.Errorf("%d.%d : %s %v %d %q", c.build, c.ubr, status, missing, required, reason)
		}
	}
	// Une CVE publiée après la collecte n'est pas reprochée.
	_, missing, _, _ := table.patchLevel(20348, 5139, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if len(missing) != 0 {
		t.Errorf("CVE futures reprochées : %v", missing)
	}
	_, missing, _, _ = table.patchLevel(20348, 5870, now)
	if !slices.Equal(missing, []string{"CVE-2026-132566", "CVE-2026-122202"}) {
		t.Errorf("manquantes : %v", missing)
	}
}

func TestParsePatchTableRefuses(t *testing.T) {
	ok := `{"format":1,"date":"2026-01-01","builds":[20348],"entries":[{"cve":"CVE-1","title":"t","published":"2026-01-01","source":"s","fixed":{"20348":1}}]}`
	if _, err := ParsePatchTable([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{
		{`"format":1`, `"format":2`},
		{`"date":"2026-01-01"`, `"date":"01/01/2026"`},
		{`"fixed":{"20348":1}`, `"fixed":{}`},
		{`"fixed":{"20348":1}`, `"fixed":{"17763":1}`},
		{`"fixed":{"20348":1}`, `"fixd":{"20348":1}`},
		{`}]}`, `}]} {}`},
	} {
		if _, err := ParsePatchTable([]byte(strings.Replace(ok, bad[0], bad[1], 1))); err == nil {
			t.Errorf("accepté : %s", bad[1])
		}
	}
}

func TestApplyPatchLevel(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	ubr := uint32(587)
	h := DCHardening{RegistryRead: true, WindowsBuild: 20348}
	applyPatchLevel(&h, &ubr, nil, now)
	if h.PatchStatus != PatchOutdated || h.PatchRequired != "20348.6016" || h.PatchTableDate == "" {
		t.Errorf("%+v", h)
	}
	// Registre non lu : le build de l'annuaire ne suffit pas.
	h = DCHardening{WindowsBuild: 20348}
	applyPatchLevel(&h, &ubr, nil, now)
	if h.PatchStatus != PatchUnknown || h.PatchRequired != "" {
		t.Errorf("%+v", h)
	}
}
