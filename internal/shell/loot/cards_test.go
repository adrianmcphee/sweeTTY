package loot

import (
	"bytes"
	"image/jpeg"
	"strings"
	"testing"
)

func TestCardCatalog(t *testing.T) {
	seen := map[string]bool{}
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
		if c.Step == 4 {
			if c.Next != "" || strings.Contains(c.HTML, "href=") {
				t.Fatal("final card must end the trail")
			}
		} else if next := Lookup(c.Next); next == nil || next.Step != c.Step+1 || !strings.Contains(c.Plain, c.Next) {
			t.Fatalf("broken link in %s", c.Name)
		}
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
