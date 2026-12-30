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

// Room 131. Measure participation on reads, never by holding a connection.
const MinVisit = 131 * time.Second

type trail struct {
	ip                                   string
	started, firstCard, lastCredit       time.Time
	coldStep, previous, credited, visits int
	faces                                [2][4]bool
	distinct, ordered                    int
	sequence                             bool
}

type Visit struct {
	IP, Cookie           string
	Document, Back, Head bool
}

type Invitation struct {
	Cookie, Reason, Step string
	ShowCard, Allowed    bool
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

// read counts editions, not their filename aliases. A quick sweep followed
// by an idle wait and a reload is still a quick sweep.
func (t *trail) read(v Visit, step int, now time.Time) string {
	side := 0
	if v.Back {
		side = 1
	}
	if !t.faces[side][step-1] {
		t.faces[side][step-1] = true
		t.distinct++
	}
	if step == t.previous {
		return ""
	}
	t.previous = step
	if t.visits == 0 {
		t.firstCard = now
	}
	if step != t.credited && (t.visits == 0 || now.Sub(t.lastCredit) >= 20*time.Second) {
		t.credited, t.lastCredit = step, now
		t.visits++
	}
	switch {
	case !v.Document:
		t.ordered = 0
	case step == 1:
		t.ordered = 1
	case step == t.ordered+1:
		t.ordered++
		if t.ordered == 4 {
			t.sequence = true
		}
	default:
		t.ordered = 0
	}
	if step != 4 || t.distinct != 8 || t.visits < 3 || now.Sub(t.firstCard) < MinVisit {
		return ""
	}
	if t.sequence {
		return "trail"
	}
	return "return"
}

// Step zero is the .env breadcrumb. A first backup request gets an ordinary
// listing until this reader follows a different step. HEAD never advances it.
func (b *Board) Visit(v Visit, step int, now time.Time) Invitation {
	if v.IP == "" || step < 0 || step > 4 {
		return Invitation{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	key := b.key(v.Cookie)
	if b.reader(key, v.IP, now) != nil {
		return Invitation{ShowCard: step != 0, Allowed: true}
	}
	t := b.trails[key]
	if t == nil || t.ip != v.IP || now.Before(t.started) || !now.Before(t.started.Add(ttl)) {
		if v.Head {
			return Invitation{}
		}
		if b.name == "" {
			b.name = "sid_" + rand.Text()[:8]
			b.trails = make(map[string]*trail)
			b.readers = make(map[string]*reader)
		}
		key = rand.Text()
		delete(b.trails, b.queue[b.next])
		b.queue[b.next] = key
		b.next = (b.next + 1) % maxTrails
		b.trails[key] = &trail{ip: v.IP, started: now, coldStep: step}
		return Invitation{Cookie: b.issue(key)}
	}
	if step == 0 || t.visits == 0 && step == t.coldStep {
		return Invitation{}
	}
	out := Invitation{ShowCard: true}
	if v.Head {
		return out
	}
	before := t.distinct
	out.Reason = t.read(v, step, now)
	if t.distinct != before {
		switch t.distinct {
		case 1:
			out.Step = "first"
		case 2:
			out.Step = "next"
		}
	}
	if out.Reason == "" {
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
	return Invitation{Cookie: b.issue(key), ShowCard: true, Allowed: true, Reason: out.Reason}
}
