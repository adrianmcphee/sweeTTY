package fanclub

import (
	"strings"
	"testing"
	"time"

	"sweetty/internal/event"
)

type scriptedConsole struct {
	lines   []string
	out     strings.Builder
	actions []event.BoardAction
	rewards []string
}

func (c *scriptedConsole) Writeln(s string) { c.out.WriteString(s + "\n") }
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
	term.Run(c, func(kind string) { c.rewards = append(c.rewards, kind) })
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
