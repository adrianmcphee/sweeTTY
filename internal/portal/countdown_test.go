package portal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sweetty/internal/config"
	"sweetty/internal/event"
)

func chartPicks(t *testing.T, p *Portal, query string) chart {
	t.Helper()
	wire := storeGet(t, p, "/dashboard/countdown"+query)
	var d struct{ Picks chart }
	if err := json.Unmarshal([]byte(wire), &d); err != nil || d.Picks == nil || strings.Contains(wire, "SECRET") {
		t.Fatalf("unexpected countdown response: %s (%v)", wire, err)
	}
	return d.Picks
}

func TestCountdownCuesAcrossMidnight(t *testing.T) {
	p, dir := newPortalWithRecordDir(t)
	p.cfg.Listeners = []config.Listener{{Port: 40023, PublicPort: 23}}
	midnight := time.Now().UTC().Truncate(24 * time.Hour).UnixMilli()
	record := func(id, kind, command, note string, offset int64) {
		e := event.Entry{Session: id, Event: kind, Protocol: "telnet", Port: 40023, SrcIP: "192.0.2.1",
			Time:    time.UnixMilli(midnight + offset).UTC().Format(time.RFC3339Nano),
			Command: command, Note: note, URL: "SECRET", Password: "SECRET", Filename: "SECRET"}
		line, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		appendLog(t, p, string(line))
	}
	record("older", "SESSION_START", "", "", -5000)
	record("older", "HONEYTOKEN", "", "web-backup:/backup.sql", -4000)
	record("older", "SESSION_END", "", "", -3500)
	record("sessABC123", "SESSION_START", "", "", -3000)
	record("sessABC123", "COMMAND", "whoami SECRET", "", -1000)
	record("sessABC123", "COMMAND", "id", "", -900)
	record("sessABC123", "COMMAND", "SECRET", "", -800)
	record("sessABC123", "COMMAND", "cat SECRET", "", -700)
	record("sessABC123", "HONEYTOKEN", "", "vault:SECRET", 0)
	record("sessABC123", "DOWNLOAD_ATTEMPT", "", "", 700)
	record("sessABC123", "DOWNLOAD_ATTEMPT", "", "", 800)
	if got := chartPicks(t, p, ""); len(got) != 0 {
		t.Fatal("included an open session", got)
	}
	record("sessABC123", "SESSION_END", "", "", 1000)
	record("chatty", "SESSION_START", "", "", 1100)
	for i := range 24 {
		record("chatty", "COMMAND", "hostname", "", 1200+int64(i))
	}
	record("chatty", "SESSION_END", "", "", 1300)
	for _, q := range []string{"", "?show=jt", "?show=commands", "?show=payloads"} {
		got := chartPicks(t, p, q)
		if len(got) != 1 {
			t.Fatalf("expected one IP for %s: %+v", q, got)
		}
		x := got[0]
		if x.ID != "sessABC123" || !x.Recorded || x.Port != 23 || x.Duration != 4000 || x.Reveal != "Vault" ||
			!slices.Equal(x.Topics, []string{"Identity", "Read"}) || x.Highlight != 1 ||
			!slices.Equal(x.Cues, []cue{{"Command", 2000}, {"JT reveal", 3000}, {"Download attempt", 3700}}) {
			t.Fatalf("incorrect pick for %s: %+v", q, x)
		}
	}
	if got := chartPicks(t, p, "?day=yesterday"); len(got) != 1 || got[0].Reveal != "Highlights" {
		t.Fatal(got)
	}
	if err := os.Remove(filepath.Join(dir, "sessABC123.cast")); err != nil {
		t.Fatal(err)
	}
	if got := chartPicks(t, p, ""); len(got) != 1 || got[0].Recorded {
		t.Fatal("expired cast marked recorded", got)
	}

	// A replacement may be at least as large as the original.
	if err := os.Rename(p.cfg.LogFile, p.cfg.LogFile+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.cfg.LogFile, []byte(strings.Repeat("\n", 32000)), 0600); err != nil {
		t.Fatal(err)
	}
	if got := chartPicks(t, p, ""); len(got) != 0 {
		t.Fatal("stale picks after rotation", got)
	}
}

func TestCountdownIndependentChartsAndBounds(t *testing.T) {
	p := newTestPortal(t)
	l := &p.store.live
	ms := time.Now().UTC().Truncate(24 * time.Hour).UnixMilli()
	visit := func(id, ip string, actions ...string) {
		for _, kind := range append(append([]string{"SESSION_START"}, actions...), "SESSION_END") {
			ms++
			l.fold(event.Entry{Session: id, Event: kind, SrcIP: ip, EpochMs: ms})
		}
	}
	visit("scan", "192.0.2.3", "PORT_SCAN", "CREDENTIAL")
	visit("tooOld", "192.0.2.4", "COMMAND")
	visit("no/path", "192.0.2.5", "HONEYTOKEN")
	if got := chartPicks(t, p, ""); len(got) != 1 || got[0].ID != "tooOld" {
		t.Fatal("invalid ID or scan", got)
	}
	for i := range 15 {
		visit(fmt.Sprint("jt", i), fmt.Sprint("192.0.2.", i+10), "HONEYTOKEN")
	}
	visit("onlyCmd", "192.0.2.19", "COMMAND")
	visit("winner", "192.0.2.10", "COMMAND", "DOWNLOAD_ATTEMPT", "EXEC_ATTEMPT", "DROPPER")
	visit("repeat", "192.0.2.10", "CREDENTIAL", "COMMAND")
	if got := chartPicks(t, p, ""); len(got) != 10 || got[0].ID != "winner" || got[1].ID != "jt14" || got[9].ID != "jt6" || got[0].Highlight != 3 {
		t.Fatal(got)
	}
	if got := chartPicks(t, p, "?show=commands"); len(got) != 3 || got[1].ID != "onlyCmd" {
		t.Fatal(got)
	}
	if got := chartPicks(t, p, "?show=jt"); len(got) != 10 || got[0].ID != "jt14" || got[9].ID != "jt5" {
		t.Fatal(got)
	}
	if got := chartPicks(t, p, "?show=payloads"); len(got) != 1 || got[0].ID != "winner" {
		t.Fatal(got)
	}
	for i := range 3 * maxProjectedSources {
		l.fold(event.Entry{Session: fmt.Sprint("orphan", i), Event: "SESSION_START", EpochMs: ms})
	}
	if len(l.byID) > maxProjectedSources || len(l.order) > 2*maxProjectedSources {
		t.Fatal("unbounded live state")
	}
	visit("newest", "192.0.2.92", "HONEYTOKEN", "COMMAND", "EXEC_ATTEMPT", "DROPPER", "DOWNLOAD_ATTEMPT")
	if got := chartPicks(t, p, ""); got[0].ID != "newest" {
		t.Fatal("orphans crowded out new session")
	}
}

func TestDashboardCountdownAndSeek(t *testing.T) {
	body := dashGet(t, newTestPortal(t), "/").Body.String()
	for _, want := range []string{"Justin’s", "TOTAL REQUEST LOG", "chart_day", "/dashboard/countdown?", "Next pick", "Seek recording", "clearMatch();termEl.textContent", "playPick(picks,i", "quantity(matches.length,'source')", "quantity(recent.length,'reveal')", "sources_capped?'+':''"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing dashboard control %q", want)
		}
	}
}
