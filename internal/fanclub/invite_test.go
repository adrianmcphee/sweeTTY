package fanclub

import (
	"strings"
	"testing"
	"time"
)

func TestInvitationBoundaries(t *testing.T) {
	var b Board
	t0 := time.Now()
	v := Visit{IP: "192.0.2.1"}
	visit := func(step int, elapsed time.Duration) Invitation {
		r := b.Visit(v, step, t0.Add(elapsed))
		if r.Cookie != "" {
			v.Cookie, _, _ = strings.Cut(r.Cookie, ";")
		}
		return r
	}
	v.Head = true
	if r := visit(1, 0); r.Cookie != "" || r.ShowCard {
		t.Fatal("HEAD started a trail")
	}
	v.Head = false
	if visit(1, 0).ShowCard || visit(1, 2*time.Second).ShowCard {
		t.Fatal("cold card disclosed")
	}
	old := v.Cookie
	for i, step := range []int{2, 3, 4, 1, 2, 3, 4, 1} {
		v.Back = i >= 4
		if got := visit(step, 3*time.Second); got.Allowed || !got.ShowCard {
			t.Fatal("fast sweep", i, got)
		}
	}
	if visit(1, 3*time.Minute).Allowed || visit(4, 3*time.Minute).Allowed {
		t.Fatal("idle burst earned a board")
	}
	if visit(2, 4*time.Minute).Allowed {
		t.Fatal("opened before end of side")
	}
	v.Head = true
	if visit(4, 5*time.Minute).Allowed {
		t.Fatal("HEAD advanced")
	}
	v.Head = false
	if r := visit(4, 5*time.Minute); !r.Allowed || r.Reason != "return" || old == v.Cookie {
		t.Fatal(r)
	}
	if r := visit(2, 6*time.Minute); !r.Allowed || r.Reason != "" || r.Cookie != "" {
		t.Fatal("repeated invitation")
	}
	get := Request{Method: "GET", IP: v.IP, Cookie: v.Cookie, Target: "/forum/"}
	if !b.Handle(get).Opened || b.Handle(get).Opened {
		t.Fatal("first index open")
	}
	for _, q := range []Request{{Method: "GET", IP: v.IP, Cookie: old, Target: "/forum/"}, {Method: "GET", IP: v.IP, Target: "/forum/?photo=blue"}, {Method: "GET", IP: "192.0.2.2", Cookie: v.Cookie, Target: "/forum/"}, submit("vote=Blue+shades")} {
		if r := b.Handle(q); r.Code != 0 || r.Action != nil {
			t.Fatal("uninvited access")
		}
	}
	var another Board
	if another.Handle(get).Code != 0 {
		t.Fatal("crossed listener")
	}
	for range maxTrails + 10 {
		v.Cookie = ""
		visit(1, 0)
	}
	if len(b.trails) > maxTrails || b.Handle(get).Code != 200 {
		t.Fatal("trail pressure affected a reader")
	}
	if r := visit(3, ttl); r.Cookie == "" || r.ShowCard {
		t.Fatal("expired trail")
	}
}

func TestOrderedDocuments(t *testing.T) {
	for _, tc := range []struct {
		name        string
		elapsed     time.Duration
		back, allow bool
	}{
		{"just early", MinVisit - time.Nanosecond, true, false},
		{"two plays of side A", MinVisit, false, false},
		{"full tape", MinVisit, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b Board
			now := time.Now()
			v := Visit{IP: "192.0.2.9", Document: true}
			v.Cookie, _, _ = strings.Cut(b.Visit(v, 0, now).Cookie, ";")
			for i, step := range []int{1, 2, 3, 4, 1, 2, 3, 4} {
				v.Back = i >= 4 && tc.back
				at := now.Add(time.Duration(i) * 15 * time.Second)
				if i == 7 {
					at = now.Add(tc.elapsed)
				}
				r := b.Visit(v, step, at)
				if r.Allowed != (i == 7 && tc.allow) || r.Allowed != (r.Reason == "trail") {
					t.Fatal(i, r)
				}
			}
		})
	}
}
