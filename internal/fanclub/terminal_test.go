package fanclub

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"sweetty/internal/event"
	"sweetty/internal/term"
)

type scriptedConsole struct {
	lines   []string
	out     strings.Builder
	actions []event.BoardAction
	rewards []string
	display term.Display
}

func (c *scriptedConsole) Screen() term.Screen { return c.display.Screen() }
func (c *scriptedConsole) Writeln(s string)    { c.out.WriteString(s + "\n") }
func (c *scriptedConsole) Prompt(s string) (string, bool) {
	if len(c.lines) == 0 {
		return "", false
	}
	line := c.lines[0]
	c.lines = c.lines[1:]
	return line, true
}
func (c *scriptedConsole) LogBoard(a *event.BoardAction) { c.actions = append(c.actions, *a) }
func (c *scriptedConsole) play(term *Terminal, lines ...string) string {
	c.lines = lines
	c.out.Reset()
	term.Run(c, func(kind string) { c.rewards = append(c.rewards, kind) }, func() string { return "COLOR SCAN" })
	return c.out.String()
}

func TestTerminalClub(t *testing.T) {
	var line, other Terminal
	var c scriptedConsole
	got := c.play(&line, "k", "p", "4", "2", "f", "g", "8", "g", "r", "LindsJT", "hey", "r", "Jess2", "A\x1b]0;hi\x07\u202eB", "", "k", "p", "q")
	for _, want := range []string{"no he said hi back", "peeled the glue", "screen name is taken", "ROOM 131", "Jess2"} {
		if !strings.Contains(got, want) {
			t.Error("expected", want)
		}
	}
	if strings.Contains(got, "\x1b]") || strings.ContainsAny(got, "\x07\u202e") || len(c.actions) != 1 || c.actions[0].Kind != "Reply" || strings.Join(c.rewards, ",") != "fortune" {
		t.Fatal("terminal injection or early rewards")
	}
	if strings.Contains(c.play(&other, "g", "q"), "Jess2") {
		t.Fatal("shared entry")
	}
	line.r.Posts[0].Posted = time.Now().Add(-time.Minute)
	got = c.play(&line, "g", "v", "1", "v", "2", "b", "n", "5", "dialup", "Jess2", "my mom picked up", "r", "Jess2", "again", "p", "q")
	if !strings.Contains(got, "mint on ur pillow") || !strings.Contains(got, "vote is already in") || len(c.actions) != 4 || c.actions[2].Kind != "Topic" || c.actions[3].Title != "dialup" || strings.Join(c.rewards, ",") != "fortune,photo" {
		t.Fatal("private replies, votes or unlocks")
	}
	c.play(&line, "g", "r", "partial")
	if len(c.actions) != 4 {
		t.Fatal("EOF inside post accepted")
	}
	for i := 3; i <= maxPosts; i++ {
		c.play(&line, "g", "r", "Jess2", "hi", "q")
	}
	if len(line.r.Posts) != maxPosts || len(c.actions) != maxPosts+1 {
		t.Fatal("posting limit")
	}
}

func TestInnTerminals(t *testing.T) {
	for _, cols := range []int{24, 30, 31, 40, 66, 67, 70, 72, 73, 74, 80, 120} {
		for _, kind := range []string{"dumb", "XTERM-256COLOR"} {
			var line Terminal
			var c scriptedConsole
			c.display.SetType(kind)
			c.display.Resize(uint32(cols))
			start := c.play(&line, "q")
			if strings.Contains(start, "ROOM 131") || strings.Contains(start, "[P]ic") || !strings.Contains(start, "[A]rt") {
				t.Fatal("wrong rewards at entry")
			}
			if cols >= 30 && !strings.Contains(start, ".oO@OOoO@Oo.") {
				t.Fatal("no Justin on the index")
			}
			if cols == 80 && strings.Count(start, "\n") > 23 {
				t.Fatal("index exceeds 80x24")
			}
			art := c.play(&line, "a", "p", "q")
			if !strings.Contains(art, "Members only!!") || !strings.Contains(art, "JT + _") || len(c.rewards) > 0 {
				t.Fatal("poster changed membership")
			}
			posts := c.play(&line, "g", "r", "Jess2", strings.Repeat("x", 479), "r", "Jess2", strings.Repeat("界", 480), "r", "Jess2", "again", "k", "b", "a", "p", "q")
			if !strings.Contains(posts, "JT + J") {
				t.Fatal("missing locker initial")
			}
			if strings.Join(c.rewards, ",") != "photo" || strings.Contains(posts, "COLOR SCAN") != c.Screen().Photo() {
				t.Fatal("scan for", kind, cols)
			}
			if !c.Screen().Photo() && cols >= 31 && !strings.Contains(posts, smallScan) && !strings.Contains(posts, scan) {
				t.Fatal("missing printable scan")
			}
			out := start + art + posts
			if kind == "dumb" && strings.IndexFunc(out, func(r rune) bool { return r != '\n' && (r < 32 || r > 126) }) != -1 {
				t.Fatal("escape or non-ASCII text reached plain client")
			}
			for _, row := range strings.Split(out, "\n") {
				row = strings.NewReplacer(blue, "", pink, "", normal, "").Replace(row)
				if !utf8.ValidString(row) || len(row) >= cols {
					t.Fatalf("invalid or wrapped row at %d columns: %q", cols, row)
				}
			}
		}
	}
}

func TestTerminalReturnOnce(t *testing.T) {
	var line Terminal
	var c scriptedConsole
	var steps []string
	line.OnStep = func(step string) { steps = append(steps, step) }
	c.play(&line, "g", "r", "TapeDeck", "mom taped over Justin", "q")
	line.r.Posts[0].Posted = time.Now().Add(-time.Minute)
	if got := c.play(&line, "g", "", "b", "g", "q"); !strings.Contains(got, "TAXES 97") {
		t.Fatal("missing tape reply")
	}
	if strings.Join(steps, ",") != "post,return" || len(c.actions) != 1 {
		t.Fatalf("milestones %v, posts %d", steps, len(c.actions))
	}
}

func TestTerminalMail(t *testing.T) {
	var line Terminal
	var c scriptedConsole
	c.play(&line, "g", "r", "TapeDeck", "My locker", "q")
	line.r.Posts[0].Posted = time.Now().Add(-time.Minute)
	if got := c.play(&line, "m", "m", "q"); !strings.Contains(got, "U got [M]ail!!") || !strings.Contains(got, "janitor") || !strings.Contains(got, "No new mail") {
		t.Fatal("missing mail or repeated notification")
	}
	if got := c.play(&line, "q"); strings.Contains(got, "U got [M]ail!!") {
		t.Fatal("redial reset mail")
	}
}
