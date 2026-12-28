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
	if visit(1, 0).Allowed || visit(2, time.Second).Allowed || visit(3, time.Minute).Allowed || visit(4, 119*time.Second).Allowed {
		t.Fatal("early admission")
	}
	old := v.Cookie
	if r := visit(4, 2*time.Minute); !r.Allowed || r.Reason != "return" || v.Cookie == old {
		t.Fatal(r)
	}
	if visit(1, 3*time.Minute).Reason != "" {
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
	for range maxTrails + 10 {
		v.Cookie = ""
		visit(1, 0)
	}
	if len(b.trails) > maxTrails || b.Handle(get).Code != 200 {
		t.Fatal("trail pressure affected a reader")
	}
	if visit(1, 4*time.Minute).Allowed || visit(2, 5*time.Minute).Allowed || visit(3, 2*time.Hour).Allowed {
		t.Fatal("duplicates or stale progress counted")
	}
}

func TestOrderedDocuments(t *testing.T) {
	var b Board
	v := Visit{IP: "192.0.2.9", Document: true}
	for i, step := range []int{4, 1, 3, 2, 4, 1, 2, 2, 3, 4} {
		r := b.Visit(v, step, time.Now())
		if r.Allowed != (i == 9) {
			t.Fatal("wrong step", i)
		}
		if r.Cookie != "" {
			v.Cookie, _, _ = strings.Cut(r.Cookie, ";")
		}
	}
	var another Board
	if another.Handle(Request{Method: "GET", IP: v.IP, Cookie: v.Cookie, Target: "/forum/"}).Code != 0 {
		t.Fatal("crossed listener")
	}
}
