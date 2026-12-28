package fanclub

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"html/template"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"sweetty/internal/event"
	"sweetty/internal/shell/loot"
)

const (
	maxReaders = 512
	maxPosts   = 16
	ttl        = time.Hour
	cookieName = "jj99"
)

var choices = []string{"Blue shades", "Yellow vest", "Frosted tips"}
var photos = map[string]string{"blue": "jt3.jpg", "vest": "jt4.jpg", "tips": "jt6.jpg", "exclusive": "jt5.jpg"}

type contribution struct {
	Posted             time.Time
	Topic, Room, Title string
	Msg                message
}
type reader struct {
	IP      string
	Expires time.Time
	Vote    string
	Posts   []contribution
}
type Board struct {
	mu      sync.Mutex
	readers map[string]*reader
	votes   [3]int
}

type Request struct {
	Listener                                            int
	Method, Target, Body, IP, Cookie, ContentType, Site string
	Preview                                             bool
}
type Response struct {
	Code                         int
	Type, Body, Location, Cookie string
	Action                       *event.BoardAction
	Reveal                       string
}

func reject(code int, detail string) Response {
	return Response{Code: code, Type: "text/plain; charset=utf-8", Body: detail}
}

func Routes(path string) bool {
	switch path {
	case "/forum/", "/forum", "/bbs", "/bbs/", "/forum/index.php", "/guestbook", "/board/":
		return true
	}
	return false
}

// The form accepts a few bounded plain text fields. Do not retain slices
// of the request or interpret posted markup, links or terminal escapes.
func field(v string, limit int) string {
	v = strings.TrimSpace(v)
	if !utf8.ValidString(v) || utf8.RuneCountInString(v) > limit {
		return ""
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, v))
}

func (b *Board) Handle(q Request) Response {
	path, raw, _ := strings.Cut(q.Target, "?")
	if !q.Preview && path != "/forum/" {
		return Response{Code: 303, Location: "/forum/"}
	}
	if len(raw) > 256 {
		return reject(400, "Bad request")
	}
	query, err := url.ParseQuery(raw)
	if err != nil {
		return reject(400, "Bad request")
	}
	if q.Method != "GET" && q.Method != "HEAD" && (q.Method != "POST" || q.Preview) {
		return reject(405, "Method not allowed")
	}
	key := ""
	if !q.Preview {
		// The only cookie we issue is an unquoted base32 token.
		name := cookieName + strconv.Itoa(q.Listener)
		for part := range strings.SplitSeq(q.Cookie, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && k == name {
				key = v
				break
			}
		}
	}
	now := time.Now()
	b.mu.Lock()
	r := b.readers[key]
	if r != nil && !now.Before(r.Expires) {
		delete(b.readers, key)
		r = nil
	}
	if r != nil && r.IP != q.IP {
		r = nil
	}
	if q.Method == "POST" {
		defer b.mu.Unlock()
		return b.post(q, r, now)
	}
	var mine reader
	if r != nil {
		mine = *r
		mine.Posts = slices.Clone(r.Posts)
	}
	votes := b.votes
	b.mu.Unlock()
	if name := query.Get("photo"); name != "" {
		file := photos[name]
		if file == "" || name == "exclusive" && len(mine.Posts) < 3 && !q.Preview {
			return reject(404, "Photo unavailable")
		}
		return Response{Code: 200, Type: "image/jpeg", Body: string(loot.Photo(file))}
	}
	return render(query, mine, votes, q.Preview)
}

func (b *Board) post(q Request, r *reader, now time.Time) Response {
	if q.Site != "" && q.Site != "same-origin" && q.Site != "none" {
		return reject(403, "Please use the message board form.")
	}
	if len(q.Body) > 4096 {
		return reject(413, "Message too long.")
	}
	ct, _, _ := strings.Cut(q.ContentType, ";")
	if !strings.EqualFold(strings.TrimSpace(ct), "application/x-www-form-urlencoded") {
		return reject(415, "Please use the message board form.")
	}
	f, err := url.ParseQuery(q.Body)
	if err != nil || len(f) > 6 {
		return reject(400, "Bad form")
	}
	for k, values := range f {
		if len(values) != 1 || !slices.Contains([]string{"vote", "name", "topic", "room", "title", "text"}, k) {
			return reject(400, "Invalid field")
		}
	}
	create := r == nil
	if create {
		r = &reader{IP: q.IP, Expires: now.Add(ttl)}
	}
	a := &event.BoardAction{}
	resp := Response{Code: 303, Location: "/forum/", Action: a}
	if vote := f.Get("vote"); f.Has("vote") {
		i := slices.Index(choices, vote)
		if i < 0 || len(f) != 1 {
			return reject(400, "Choose one photo.")
		}
		if r.Vote != "" {
			return reject(409, "Your vote is already in!")
		}
		r.Vote = choices[i]
		b.votes[i]++
		a.Kind = "Vote"
		a.Title = r.Vote
	} else {
		if len(r.Posts) >= maxPosts {
			return reject(429, "Posting limit reached. Give the modem a rest!")
		}
		name, text := field(f.Get("name"), 22), field(f.Get("text"), 480)
		if name == "" || text == "" {
			return reject(400, "Please enter a screen name and a message (up to 480 characters).")
		}
		for _, u := range members {
			if strings.EqualFold(name, u.Name) {
				return reject(409, "That screen name is taken. Please choose another.")
			}
		}
		id := f.Get("topic")
		if (id == "" && (f.Has("topic") || len(f) != 4)) || (id != "" && len(f) != 3) {
			return reject(400, "Invalid fields")
		}
		if id == "" {
			a.Room = field(f.Get("room"), 24)
			a.Title = field(f.Get("title"), 72)
			if a.Title == "" || !slices.Contains(rooms, a.Room) {
				return reject(400, "Choose a board and enter a subject.")
			}
			a.Kind = "Topic"
			id = "post" + strconv.Itoa(len(r.Posts)+1)
		} else {
			for _, t := range topics(*r) {
				if id == t.ID {
					a.Room = t.Room
					a.Title = t.Title
					break
				}
			}
			if a.Title == "" {
				return reject(404, "Topic unavailable.")
			}
			a.Kind = "Reply"
		}
		a.Name = name
		a.Text = text
		r.Posts = append(r.Posts, contribution{now, strings.Clone(id), a.Room, a.Title, message{name, text, "", "Nov 20, 1999"}})
		resp.Location = "/forum/?topic=" + id + "#latest"
	}
	if create {
		if b.readers == nil {
			b.readers = make(map[string]*reader)
		}
		if len(b.readers) >= maxReaders {
			var oldest string
			for k, x := range b.readers {
				if oldest == "" || x.Expires.Before(b.readers[oldest].Expires) {
					oldest = k
				}
			}
			delete(b.readers, oldest)
		}
		key := rand.Text()
		b.readers[key] = r
		resp.Cookie = cookieName + strconv.Itoa(q.Listener) + "=" + key + "; Path=/forum/; Max-Age=" + strconv.Itoa(int(ttl.Seconds())) + "; HttpOnly; SameSite=Strict"
	}
	return resp
}

// Copy before appending, including when a seed slice has spare capacity.
func topics(r reader) []thread {
	list := slices.Clone(archive)
	answered := map[string]bool{}
	for i, p := range r.Posts {
		t := thread{ID: p.Topic, Room: p.Room, Title: p.Title}
		for i, old := range list {
			if old.ID == p.Topic {
				t = old
				list = slices.Delete(list, i, i+1)
				break
			}
		}
		t.Messages = append(slices.Clip(t.Messages), p.Msg)
		// Simulate one regular checking back in each conversation. Derive
		// it on read, without timers, extra writes or synthetic log events.
		if !answered[p.Topic] && time.Since(p.Posted) >= 45*time.Second {
			answered[p.Topic] = true
			next := i + 1
			for next < len(r.Posts) && r.Posts[next].Topic != p.Topic {
				next++
			}
			if next == len(r.Posts) || r.Posts[next].Posted.Sub(p.Posted) >= 45*time.Second {
				t.Messages = append(t.Messages, regularReply(p.Topic, p.Room))
			} else {
				answered[p.Topic] = false
			}
		}
		list = append([]thread{t}, list...)
	}
	return list
}

//go:embed board.html
var page string

var view = template.Must(template.New("club").Funcs(template.FuncMap{
	"photosForPoll": func() []string { return []string{"blue", "vest", "tips"} },
	"last":          func(t thread) message { return t.Messages[len(t.Messages)-1] },
	"replies":       func(t thread) int { return len(t.Messages) - 1 },
	"initial":       func(s string) string { r, _ := utf8.DecodeRuneInString(s); return strings.ToUpper(string(r)) },
}).Parse(page))

type pageData struct {
	Preview, Directory, New, Pass, Photo bool
	Game                                 bool
	Color, Fortune                       string
	Flaps                                []string
	Name, Room, Find, Vote               string
	Threads                              []thread
	Topic                                *thread
	Members                              []member
	Rooms, Choices                       []string
	Votes                                [3]int
	Posts, Total                         int
}

func render(q url.Values, r reader, votes [3]int, preview bool) Response {
	d := pageData{Preview: preview, Members: members, Rooms: rooms, Choices: choices, Votes: votes, Posts: len(r.Posts), Vote: r.Vote, Room: q.Get("room"), Find: field(q.Get("find"), 40)}
	if d.Posts > 0 {
		d.Name = r.Posts[d.Posts-1].Msg.Name
	}
	d.Game = q.Has("game")
	if d.Game {
		d.Color = q.Get("game")
		switch d.Color {
		case "":
		case "Pink", "Blue":
			d.Flaps = []string{"1", "2", "5", "6"}
		case "Red", "Green":
			d.Flaps = []string{"3", "4", "7", "8"}
		default:
			return reject(404, "Choose a color.")
		}
		d.Fortune = q.Get("flap")
		if d.Fortune != "" && !slices.Contains(d.Flaps, d.Fortune) {
			return reject(404, "Choose a number.")
		}
	}
	d.Directory = q.Has("members")
	d.New = q.Has("new") && !preview
	d.Pass = q.Has("pass") && (d.Posts > 0 || preview)
	d.Photo = q.Has("exclusive") && (d.Posts >= 3 || preview)
	if d.Room != "" && !slices.Contains(rooms, d.Room) {
		return reject(404, "Board unavailable.")
	}
	for _, t := range topics(r) {
		d.Total += len(t.Messages)
		if t.ID == q.Get("topic") {
			d.Topic = &t
		}
		if d.Room != "" && d.Room != t.Room {
			continue
		}
		match := strings.Contains(strings.ToLower(t.Title), strings.ToLower(d.Find))
		for _, m := range t.Messages {
			if !match && strings.Contains(strings.ToLower(m.Name+" "+m.Text), strings.ToLower(d.Find)) {
				match = true
			}
		}
		if match {
			d.Threads = append(d.Threads, t)
		}
	}
	if q.Has("topic") && d.Topic == nil {
		return reject(404, "Topic unavailable.")
	}
	var out bytes.Buffer
	if err := view.Execute(&out, d); err != nil {
		return reject(500, "Please try again.")
	}
	resp := Response{Code: 200, Type: "text/html; charset=utf-8", Body: out.String()}
	if !preview && d.Game && d.Fortune != "" {
		resp.Reveal = "fortune"
	}
	if !preview && !d.Game && !d.Pass && d.Photo {
		resp.Reveal = "photo"
	}
	return resp
}
