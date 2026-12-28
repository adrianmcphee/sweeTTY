package fanclub

import (
	"crypto/rand"
	"strconv"
	"strings"
	"time"
)

// A fresh visit cannot evict someone using the board. The two pools have
// independent limits. Only successful backup GETs can start a visit.
const maxTrails = 2048

type trail struct {
	ip                string
	started           time.Time
	seen              [4]bool
	distinct, ordered int
}

type Visit struct {
	IP, Cookie string
	Document   bool
}

type Invitation struct {
	Cookie, Reason string
	Allowed        bool
}

func (b *Board) key(raw string) string {
	if b.name == "" {
		return ""
	}
	for part := range strings.SplitSeq(raw, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && k == b.name {
			return v
		}
	}
	return ""
}

func (b *Board) issue(key string) string {
	return b.name + "=" + key + "; Path=/; Max-Age=" + strconv.Itoa(int(ttl.Seconds())) + "; HttpOnly; SameSite=Strict"
}

// Called with the board locked. Cookies travel across ports, so give each
// listener its own opaque name. Neither a port nor a source IP is a ticket.
func (b *Board) reader(key, ip string, now time.Time) *reader {
	r := b.readers[key]
	if r == nil || r.IP != ip {
		return nil
	}
	if !now.Before(r.Expires) {
		delete(b.readers, key)
		return nil
	}
	return r
}

func (b *Board) Visit(v Visit, step int, now time.Time) Invitation {
	if v.IP == "" || step < 1 || step > 4 {
		return Invitation{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.name == "" {
		b.name = "sid_" + rand.Text()[:8]
		b.trails = make(map[string]*trail)
		b.readers = make(map[string]*reader)
	}
	key := b.key(v.Cookie)
	if b.reader(key, v.IP, now) != nil {
		return Invitation{Allowed: true}
	}
	t := b.trails[key]
	var out Invitation
	if t == nil || t.ip != v.IP || !now.Before(t.started.Add(ttl)) {
		key = rand.Text()
		t = &trail{ip: v.IP, started: now}
		delete(b.trails, b.queue[b.next])
		b.queue[b.next] = key
		b.next = (b.next + 1) % maxTrails
		b.trails[key] = t
		out.Cookie = b.issue(key)
	}
	if !t.seen[step-1] {
		t.seen[step-1] = true
		t.distinct++
	}
	// A deliberate reading sequence is a useful signal, never proof of a
	// human. Ignore duplicate reads. A skipped step breaks the sequence.
	if v.Document && step != t.ordered {
		switch {
		case step == t.ordered+1:
			t.ordered++
		case step == 1:
			t.ordered = 1
		default:
			t.ordered = 0
		}
	}
	switch {
	case t.ordered == 4:
		out.Reason = "trail"
	case t.distinct >= 3 && now.Sub(t.started) >= 2*time.Minute:
		out.Reason = "return"
	default:
		return out
	}
	delete(b.trails, key)
	if len(b.readers) >= maxReaders {
		var oldest string
		for k, x := range b.readers {
			if oldest == "" || x.Expires.Before(b.readers[oldest].Expires) {
				oldest = k
			}
		}
		delete(b.readers, oldest)
	}
	// Rotate on admission. A saved progress cookie never opens the board.
	key = rand.Text()
	b.readers[key] = &reader{IP: v.IP, Expires: now.Add(ttl)}
	return Invitation{Cookie: b.issue(key), Allowed: true, Reason: out.Reason}
}
