package portal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sweetty/internal/config"
	"sweetty/internal/event"
)

func TestRecentRevealRing(t *testing.T) {
	p := newTestPortal(t)
	p.cfg.Listeners = []config.Listener{{Port: 10080, PublicPort: 80}}
	p.cfg.RecordDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(p.cfg.RecordDir, "s33.cast"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for i := 0; i < 34; i++ {
		lines = append(lines, fmt.Sprintf(`{"event":"HONEYTOKEN","src_ip":"192.0.2.1","session":"s%d","protocol":"http","port":10080,"note":"web-backup:/.env.bak","command":"private"}`, i))
	}
	appendLog(t, p, lines...)
	body := storeGet(t, p, "/dashboard/honeytokens")
	var d struct {
		Total  int
		Recent []recentReveal
	}
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	if d.Total != 34 || len(d.Recent) != recentRevealLimit || strings.Contains(body, "private") {
		t.Fatal("wrong total, ring or excessive details")
	}
	for i, r := range d.Recent {
		if r.Session != fmt.Sprintf("s%d", 33-i) || r.Recorded != (i == 0) || r.Port != 80 || r.Token != "web-backup:/.env.bak" {
			t.Fatalf("recent[%d]=%+v", i, r)
		}
	}
	if err := os.Remove(filepath.Join(p.cfg.RecordDir, "s33.cast")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storeGet(t, p, "/dashboard/honeytokens"), `"recorded":true`) {
		t.Fatal("evicted cast still listed")
	}
}

func TestRecentRevealAfterSourceCap(t *testing.T) {
	p := newTestPortal(t)
	var h honeytokenProj
	for i := 0; i <= maxProjectedSources; i++ {
		h.fold(event.Entry{Event: "HONEYTOKEN", SrcIP: fmt.Sprintf("192.0.%d.%d", i/256, i%256), Note: "vault"}, p)
	}
	last := h.recent[(h.total-1)%recentRevealLimit]
	if !h.sourcesCapped || len(h.order) != maxProjectedSources || h.byToken["vault"] != maxProjectedSources+1 ||
		last.IP != fmt.Sprintf("192.0.%d.%d", maxProjectedSources/256, maxProjectedSources%256) {
		t.Fatal("capped source details must preserve totals and new activity")
	}
}

func TestDashboardSensorAndRevealControls(t *testing.T) {
	if buildVersions["Go"] != runtime.Version() {
		t.Fatal("missing toolchain")
	}
	for _, s := range []string{"backupStep(token)", "new Set((s.tokens||[]).map(backupStep).filter(Boolean))", "Justin’s backups", "prizeLine(token)", "It’s gonna be MAAIIII.", "JT Reveals", "prizeLine(r.token)", "Justin only shares the tips.", "sensor_status", "ht_search", "ht_recent", "ht_sources", "playCast(r.session)", "prefers-reduced-motion"} {
		if !strings.Contains(dashboardHTML, s) {
			t.Errorf("dashboard missing %s", s)
		}
	}
}
