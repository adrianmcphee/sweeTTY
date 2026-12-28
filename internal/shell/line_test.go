package shell

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"sweetty/internal/fakehost"
	"sweetty/internal/fanclub"
	"sweetty/internal/persona"
	"sweetty/internal/server"
	"sweetty/internal/testharness"
)

func TestArchiveLineThreshold(t *testing.T) {
	t0 := time.Now()
	l := archiveLine{started: t0}
	l.note("a", 1, t0)
	l.note("b", 2, t0.Add(19*time.Second))
	l.note("a", 3, t0.Add(24*time.Second))
	l.note("b", 1, t0.Add(25*time.Second))
	if l.second {
		t.Fatal("one command, rapid sweep or same image counted")
	}
	l.note("b", 4, t0.Add(26*time.Second))
	if !l.second {
		t.Fatal("missed second distinct read")
	}
	sh := Shell{line: &l}
	sh.deliverMail(t0.Add(fanclub.MinVisit - time.Nanosecond))
	if l.port != "" || sh.dial("telnet 127.0.0.1 23") {
		t.Fatal("early mail or direct entry")
	}
}

type lineFixture struct{ p *persona.Persona }

func (f lineFixture) Name() string      { return "ssh" }
func (f lineFixture) ClientFirst() bool { return false }
func (f lineFixture) Handle(s *server.Session) {
	fs, p, ok := fakehost.NAS(f.p)
	if !ok {
		return
	}
	sh := newShell(s, fs, p, "root", "ubuntu", nil)
	defer sh.fs.Release()
	sh.line = &archiveLine{started: time.Now().Add(-time.Hour), firstRead: time.Now().Add(-time.Minute), firstFile: p.LootPath + "/aws_root_keys.png", firstCommand: 1}
	s.CmdCount = 1
	sh.loop()
}

func TestPrivateArchiveLine(t *testing.T) {
	p := persona.GenerateProfile("full")
	h, err := testharness.New(lineFixture{p})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	expect := func(prompt string) string {
		t.Helper()
		got, ok := h.ReadUntil(prompt, 3*time.Second)
		if !ok {
			t.Fatal("missing", prompt)
		}
		return got
	}
	send := func(line, prompt string) string { t.Helper(); h.SendLine(line); return expect(prompt) }
	expect("# ")
	if out := send("cat "+mailbox, "# "); !strings.Contains(out, "No such file") {
		t.Fatal("early mail")
	}
	if out := send("cat "+p.LootPath+"/wallet_seed_phrase.png", "# "); !strings.Contains(out, "new mail") {
		t.Fatal("missing invitation")
	}
	mail := send("cat "+mailbox, "# ")
	cmd := regexp.MustCompile("telnet [0-9.]+ [0-9]+").FindString(mail)
	if cmd == "" || !strings.Contains(cmd, p.GatewayIP) || strings.Contains(mail, "Just-Inn") {
		t.Fatal("invalid note")
	}
	if strings.Contains(send(cmd+"0", "# "), "Archive services") {
		t.Fatal("wrong port opened the line")
	}
	if strings.Contains(send(cmd, "Selection > "), "Just-Inn") {
		t.Fatal("board disclosed in banner")
	}
	if !strings.Contains(send("m", "Just-Inn > "), "LindsJT") {
		t.Fatal("missing board")
	}
	send("g", "Just-Inn > ")
	send("r", "Screen name > ")
	send("Jess2", "Message > ")
	send("My sister needs the phone", "Just-Inn > ")
	send("q", "# ")
	send(cmd, "Selection > ")
	send("m", "Just-Inn > ")
	if !strings.Contains(send("g", "Just-Inn > "), "My sister needs the phone") {
		t.Fatal("lost private entry")
	}
	send("q", "# ")
	if !strings.Contains(send("hostname", "# "), p.BackupHost) {
		t.Fatal("did not return to shell")
	}
	counts := map[string]int{}
	for _, e := range h.Entries() {
		counts[e.Event]++
	}
	for _, key := range []string{"BOARD_INVITE", "BOARD_OPEN", "BOARD_POST"} {
		if counts[key] != 1 {
			t.Error(key, counts[key])
		}
	}
}
