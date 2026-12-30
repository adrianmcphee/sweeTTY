package loot

import (
	"bytes"
	"image/jpeg"
	"strings"
	"testing"
)

func TestCardCatalog(t *testing.T) {
	seen := map[string]bool{}
	editions := [4]int{}
	for i := range cards {
		c := &cards[i]
		for _, route := range c.Paths {
			if seen[route] || Lookup(route) != c {
				t.Fatalf("ambiguous path %s", route)
			}
			seen[route] = true
		}
		if len(c.HTML) > 78<<10 || len(c.Plain) > 500 || strings.Contains(c.HTML, "<script") || strings.Contains(c.HTML, "://") {
			t.Fatalf("unbounded or external content for %s", c.Name)
		}
		if _, err := jpeg.Decode(bytes.NewReader(Photo(c.File))); err != nil {
			t.Fatal(err)
		}
		if c.Step < 1 || c.Step > 4 {
			t.Fatal("invalid step")
		}
		editions[c.Step-1]++
		next := Lookup(c.Next)
		if next == nil || next.Step != c.Step%4+1 || (c.Back != next.Back) != (c.Step == 4) || !strings.Contains(c.Plain, c.Next) || !strings.Contains(c.HTML, `href="`+c.Next+`"`) {
			t.Fatalf("broken tape link in %s", c.Name)
		}
		if strings.Contains(c.HTML, "/guestbook") || !strings.Contains(c.InvitedHTML, "/guestbook") {
			t.Fatal("wrong guestbook variant")
		}
	}
	if editions != [4]int{2, 2, 2, 2} {
		t.Fatalf("each step needs one original and one B-side, got %v", editions)
	}
	photosSeen := map[string]bool{}
	next := "/.env.bak"
	for step := 1; step <= 4; step++ {
		card := Lookup(next)
		if card == nil || card.Step != step || photosSeen[card.File] {
			t.Fatalf("missing or duplicate portrait at %s", next)
		}
		photosSeen[card.File] = true
		next = card.Next
	}
}

func TestSignedTape(t *testing.T) {
	for _, c := range cards {
		if !strings.Contains(c.HTML, c.label()) || !strings.Contains(c.Plain, c.label()) {
			t.Fatal(c.Name)
		}
		if strings.Contains(c.HTML, "Linds") || strings.Contains(c.HTML, "/guestbook") || strings.Count(c.InvitedHTML, `href="/guestbook"`) != 1 || strings.Index(c.InvitedHTML, `href="/guestbook"`) > strings.Index(c.InvitedHTML, `class="jtnext"`) || len(c.InvitedHTML) > 78<<10 {
			t.Fatal("wrong invitation", c.Name)
		}
	}
}
