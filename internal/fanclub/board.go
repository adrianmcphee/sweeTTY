package fanclub

import (
	"bytes"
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
)

var choices = []string{"Blue shades", "Yellow vest", "Frosted tips"}
var photos = map[string]string{"blue": "jt3.jpg", "vest": "jt4.jpg", "tips": "jt6.jpg", "exclusive": "jt5.jpg"}

type contribution struct {
	Posted             time.Time
	Topic, Room, Title string
	Msg                message
}
type reader struct {
	opened, checked bool
	seen            [maxPosts]bool
	IP              string
	Expires         time.Time
	Vote            string
	Posts           []contribution
}
type Board struct {
	name    string
	trails  map[string]*trail
	queue   [maxTrails]string
	next    int
	mu      sync.Mutex
	readers map[string]*reader
	votes   [3]int
}

type Request struct {
	Method, Target, Body, IP, Cookie, ContentType, Site string
	Preview                                             bool
}
type Response struct {
	Code                 int
	Type, Body, Location string
	Opened               bool
	Action               *event.BoardAction
	Reveal, Step         string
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
	// A zero response leaves the ordinary web listener in charge of its
	// own missing-page behavior, even for guessed aliases or malformed forms.
	var mine reader
	var owner *reader
	var votes [3]int
	if !q.Preview {
		now := time.Now()
		b.mu.Lock()
		r := b.reader(b.key(q.Cookie), q.IP, now)
		if r == nil {
			b.mu.Unlock()
			return Response{}
		}
		path, _, _ := strings.Cut(q.Target, "?")
		if path != "/forum/" {
			b.mu.Unlock()
			return Response{Code: 303, Location: "/forum/"}
		}
		if q.Method == "POST" {
			defer b.mu.Unlock()
			if q.Target != "/forum/" {
				return reject(400, "Bad request")
			}
			return b.post(q, r, now)
		}
		owner = r
		mine = *r
		mine.Posts = slices.Clone(r.Posts)
		votes = b.votes
		b.mu.Unlock()
	}
	if q.Method != "GET" && q.Method != "HEAD" {
		return reject(405, "Method not allowed")
	}
	_, raw, _ := strings.Cut(q.Target, "?")
	if len(raw) > 256 {
		return reject(400, "Bad request")
	}
	query, err := url.ParseQuery(raw)
	if err != nil {
		return reject(400, "Bad request")
	}
	if name := query.Get("photo"); name != "" {
		file := photos[name]
		if file == "" || name == "exclusive" && len(mine.Posts) < 3 && !q.Preview {
			return reject(404, "Photo unavailable")
		}
		return Response{Code: 200, Type: "image/jpeg", Body: string(loot.Photo(file))}
	}
	now := time.Now()
	result := renderAt(query, mine, votes, q.Preview, now)
	if owner != nil && q.Method == "GET" && result.Code == 200 {
		b.mu.Lock()
		// Count a successful page even when a bookmark skips the index.
		if !owner.opened {
			owner.opened = true
			result.Opened = true
		}
		if len(query) == 1 && len(query["topic"]) == 1 && owner.checkBack(query.Get("topic"), now) {
			result.Step = "return"
		}
		b.mu.Unlock()
	}
	return result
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
	resp := r.submit(f, now)
	if resp.Action != nil && resp.Action.Kind == "Vote" {
		b.votes[slices.Index(choices, r.Vote)]++
	}
	return resp
}

// Both interfaces use the same validated, bounded private reader. Only the
// HTTP listener aggregates its own ballots.
func (r *reader) submit(f url.Values, now time.Time) Response {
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
		if len(r.Posts) == 1 {
			resp.Step = "post"
		}
		resp.Location = "/forum/?topic=" + id + "#latest"
	}
	return resp
}

// Copy before appending, including when a seed slice has spare capacity.
func topics(r reader) []thread { return topicsAt(r, time.Now()) }

func topicsAt(r reader, now time.Time) []thread {
	list := slices.Clone(archive)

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
		if r.answeredPost(p.Topic, now) == i {
			t.Messages = append(t.Messages, replyTo(p))
		}
		list = append([]thread{t}, list...)
	}
	return list
}

//go:embed board.html
var page string

var view = template.Must(template.New("club").Funcs(template.FuncMap{
	"portrait":      func(name string) template.URL { return portraits()[name] },
	"photosForPoll": func() []string { return []string{"blue", "vest", "tips"} },
	"last":          func(t thread) message { return t.Messages[len(t.Messages)-1] },
	"replies":       func(t thread) int { return len(t.Messages) - 1 },
	"initial":       func(s string) string { r, _ := utf8.DecodeRuneInString(s); return strings.ToUpper(string(r)) },
}).Parse(page))

type pageData struct {
	Preview, Directory, New, Pass, Photo bool
	Game, Awaiting, Participated         bool
	Mail                                 *mail
	Answer                               *message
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

func flaps(color string) []string {
	switch color {
	case "Pink", "Blue":
		return []string{"1", "2", "5", "6"}
	case "Red", "Green":
		return []string{"3", "4", "7", "8"}
	}
	return nil
}

func renderAt(q url.Values, r reader, votes [3]int, preview bool, now time.Time) Response {
	d := pageData{Preview: preview, Members: members, Rooms: rooms, Choices: choices, Votes: votes, Posts: len(r.Posts), Vote: r.Vote, Room: q.Get("room"), Find: field(q.Get("find"), 40)}
	if d.Posts > 0 {
		d.Name = r.Posts[d.Posts-1].Msg.Name
	}
	d.Game = q.Has("game")
	if d.Game {
		d.Color = q.Get("game")
		d.Flaps = flaps(d.Color)
		if d.Color != "" && d.Flaps == nil {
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
	for _, t := range topicsAt(r, now) {
		d.Total += len(t.Messages)
		if t.ID == q.Get("topic") {
			d.Topic = &t
			for _, post := range r.Posts {
				if post.Topic == t.ID {
					d.Participated = true
					idx := r.answeredPost(t.ID, now)
					d.Awaiting = idx < 0
					if idx >= 0 {
						reply := replyTo(r.Posts[idx])
						d.Answer = &reply
					}
					break
				}
			}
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
	if !preview {
		d.Mail = r.nextMail(now, q.Get("topic"))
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
