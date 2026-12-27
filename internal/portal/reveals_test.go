package portal

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"sweetty/internal/config"
	"sweetty/internal/event"
	"sweetty/internal/shell/loot"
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
	for _, s := range []string{"countSteps(s)", "matchesStep(r)", "updateAlbum(d)", "Justin’s backups", "prizeLine(token)", "It’s gonna be MAAIIII.", "JT Reveals", "prizeLine(r.token)", "Justin only shares the tips.", "sensor_status", "ht_search", "ht_recent", "ht_sources", "playCast(r.session)", "prefers-reduced-motion"} {
		if !strings.Contains(dashboardHTML, s) {
			t.Errorf("dashboard missing %s", s)
		}
	}
}

func TestCardProgressAcrossAliasesAndVisits(t *testing.T) {
	p := newTestPortal(t)
	var h honeytokenProj
	const a, b = "192.0.2.1", "192.0.2.2"
	hit := func(ip, path string, delta int64) {
		h.fold(event.Entry{Event: "HONEYTOKEN", SrcIP: ip, Note: "web-backup:" + path, EpochMs: 1700000000000 + delta}, p)
	}
	hit(a, "/.env.bak", 0)
	hit(b, "/dump.sql", 101)
	hit(a, "/.env.save", 200)
	hit(a, "/db.sql", 1000)
	hit(a, "/backup.sql", 1500)
	hit(a, "/www.zip", 2000)
	hit(a, "/remote.bak", 3000)
	hit(a, "/remote.bak", 3010)
	hit(b, "/backup/.env", 500)
	hit(b, "/backup.zip", 600)
	hit(b, "/.env.old", 700)
	if h.total != 11 || h.steps != [4]int{2, 2, 2, 2} || h.complete != 2 {
		t.Fatalf("hits=%d steps=%v complete=%d", h.total, h.steps, h.complete)
	}
	if h.bySrc[a].Ordered != 1 || h.bySrc[a].LastTrailMs != 3000 || h.bySrc[b].Ordered != 0 {
		t.Fatal("repeats, skips or source mixing changed the order")
	}
	for i, path := range []string{"/.env.bak", "/backup.sql", "/site.zip", "/remote.bak"} {
		hit(b, path, 1000+int64(i)*201000)
	}
	if h.bySrc[b].Ordered != 0 {
		t.Fatal("joined requests over ten minutes apart")
	}
	h.bySrc[b].noteStep(1, 9300)
	h.bySrc[b].noteStep(2, 9100)
	if h.bySrc[b].progress != 0 {
		t.Fatal("kept progress after clock went backwards")
	}
}

func TestCardTemplatesAndPhotos(t *testing.T) {
	p := newTestPortal(t)
	if strings.Contains(loot.Previews(), "href=") || strings.Contains(loot.Previews(), "<script") || !strings.Contains(dashboardHTML, "crypto.subtle.digest(") {
		t.Fatal("previews must be local and inert")
	}
	for _, path := range []string{"/.env.bak", "/backup.sql", "/backup.zip", "/remote.bak", "/.env.orig", "/.env.old", "/backup.sql.gz", "/photos.zip"} {
		c := loot.Lookup(path)
		if !strings.Contains(dashboardHTML, fmt.Sprintf(`data-digest="%x"`, sha256.Sum256([]byte(c.HTML)))) {
			t.Fatalf("missing replay fingerprint for %s", path)
		}
		photo := dashGet(t, p, "/dashboard/jt-cards/"+c.File)
		if photo.Code != 200 || photo.Header().Get("Content-Type") != "image/jpeg" || !bytes.Equal(photo.Body.Bytes(), loot.Photo(c.File)) {
			t.Fatal("wrong preview image")
		}
	}
	if dashGet(t, p, "/dashboard/jt-cards/other.jpg").Code != 404 {
		t.Fatal("unknown photo accepted")
	}
}
