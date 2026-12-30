package fanclub

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func submit(body string) Request {
	return Request{IP: "192.0.2.1", Method: "POST", Target: "/forum/", ContentType: "application/x-www-form-urlencoded; charset=UTF-8", Body: body}
}

func inviteReader(t *testing.T, b *Board) string {
	t.Helper()
	v := Visit{IP: "192.0.2.1", Document: true}
	now := time.Now().Add(-160 * time.Second)
	for i, step := range []int{0, 1, 2, 3, 4, 1, 2, 3, 4} {
		v.Back = i > 4
		got := b.Visit(v, step, now.Add(time.Duration(i)*20*time.Second))
		if got.Allowed != (i == 8) {
			t.Fatal(i)
		}
		if got.Cookie != "" {
			c, err := http.ParseSetCookie(got.Cookie)
			if err != nil || !c.HttpOnly || c.Path != "/" || c.MaxAge != 3600 || c.SameSite != http.SameSiteStrictMode {
				t.Fatal(got.Cookie)
			}
			v.Cookie = c.Name + "=" + c.Value
		}
	}
	return v.Cookie
}

func TestPrivateThreadAndRewards(t *testing.T) {
	var b Board
	q := submit("name=Tape98&text=" + url.QueryEscape("<b>hi</b>\r\n\u202ehello") + "&room=Magazines+%26+posters&title=Double+prints")
	q.Cookie = inviteReader(t, &b)
	res := b.Handle(q)
	if res.Location != "/forum/?topic=post1#latest" || res.Action == nil || res.Action.Kind != "Topic" || strings.ContainsAny(res.Action.Text, "\r\n\u202e") {
		t.Fatalf("%+v", res)
	}
	get := Request{Method: "GET", Target: "/forum/?topic=post1", Cookie: q.Cookie, IP: q.IP}
	page := b.Handle(get)
	if page.Code != 200 || strings.Contains(page.Body, "<b>hi") || !strings.Contains(page.Body, "&lt;b&gt;hi") || !strings.Contains(page.Body, "?pass") {
		t.Fatal("missing or unsafe private post")
	}
	for _, other := range []Request{{Method: "GET", Target: get.Target, IP: q.IP}, {Method: "GET", Target: get.Target, Cookie: q.Cookie, IP: "192.0.2.2"}, {Method: "GET", Target: get.Target, Cookie: q.Cookie, IP: q.IP, Preview: true}} {
		if code := b.Handle(other).Code; code != 0 && code != 404 {
			t.Fatal("post crossed an isolation boundary")
		}
	}
	get.Target = "/forum/?photo=exclusive"
	if b.Handle(get).Code != 404 {
		t.Fatal("early photo")
	}
	q.Body = "name=Tape98&text=READY&topic=post1"
	for i := 1; i < maxPosts; i++ {
		res = b.Handle(q)
		if res.Action == nil || res.Action.Kind != "Reply" || res.Action.Title != "Double prints" {
			t.Fatalf("reply %d: %+v", i, res)
		}
	}
	if b.Handle(q).Code != 429 || b.Handle(get).Type != "image/jpeg" {
		t.Fatal("post cap or photo")
	}
	get.Target = "/forum/?exclusive"
	if b.Handle(get).Reveal != "photo" {
		t.Fatal("missing reward")
	}
	b.readers[b.key(q.Cookie)].Expires = time.Now().Add(-1)
	if b.Handle(get).Reveal != "" || len(b.readers) > 0 {
		t.Fatal("expired state")
	}
}

func TestInnGuestbook(t *testing.T) {
	var b Board
	q := submit("name=JTsPager&topic=first&text=Check+me+in")
	q.Cookie = inviteReader(t, &b)
	get := Request{Method: "GET", Target: "/forum/?topic=first", Cookie: q.Cookie, IP: q.IP}
	guestbook := b.Handle(get).Body
	for _, want := range []string{"The Just-Inn", "Front Desk", "Sign the guestbook", "Lindsey, ur Inn Keeper", "Room 131"} {
		if !strings.Contains(guestbook, want) {
			t.Errorf("guestbook missing %q", want)
		}
	}
	if strings.Contains(guestbook, "?pass") {
		t.Fatal("room key before check-in")
	}
	res := b.Handle(q)
	if res.Location != "/forum/?topic=first#latest" || res.Action == nil || res.Action.Kind != "Reply" || res.Action.Room != "Room 131" {
		t.Fatal("check-in must be a regular reply")
	}
	b.readers[b.key(q.Cookie)].Posts[0].Posted = time.Now().Add(-time.Minute)
	page := b.Handle(get)
	if !strings.Contains(page.Body, "Check me in") || strings.Count(page.Body, "mint on ur pillow") != 1 || page.Action != nil {
		t.Fatal("missing guestbook entry or Inn Keeper reply")
	}
	get.Target = "/forum/?pass"
	key := b.Handle(get).Body
	if !strings.Contains(key, "ROOM 131") || !strings.Contains(key, "JTsPager") || !strings.Contains(key, "?topic=wakeup") {
		t.Fatal("missing personalized room key")
	}
	get.Cookie = inviteReader(t, &b)
	if strings.Contains(b.Handle(get).Body, "JTsPager") {
		t.Fatal("shared room key")
	}
	get.Target = "/forum/?topic=first"
	if other := b.Handle(get).Body; strings.Contains(other, "Check me in") || strings.Contains(other, "mint on ur pillow") {
		t.Fatal("shared guestbook exchange")
	}
}

func TestInnFollowups(t *testing.T) {
	seen := map[string]string{}
	for _, thread := range archive {
		post := contribution{Posted: time.Now().Add(-time.Minute), Topic: thread.ID, Room: thread.Room, Msg: message{Name: "JTsPager", Text: "hi"}}
		got := topics(reader{Posts: []contribution{post}})[0].Messages
		if len(got) != len(thread.Messages)+2 || got[len(got)-2] != post.Msg {
			t.Fatalf("%s: expected one follow-up after the visitor", thread.ID)
		}
		reply := got[len(got)-1]
		if reply.Sig == "" || reply == regularReply("", thread.Room) {
			t.Errorf("%s: missing thread-specific reply", thread.ID)
		}
		if prev := seen[reply.Text]; prev != "" {
			t.Errorf("%s and %s share a reply", prev, thread.ID)
		}
		seen[reply.Text] = thread.ID
	}
}

func TestBoardLimitsAndVotes(t *testing.T) {
	var b Board
	cookie := inviteReader(t, &b)
	for _, body := range []string{"vote=No", "vote=Blue+shades&name=Anne", "vote=Blue+shades&vote=Blue+shades", "bad=%ff", "name=alex&text=Hello&topic=unknown", "name=lindsJT&text=a&topic=trade", "name=alex&text=" + strings.Repeat("x", 481) + "&topic=trade", strings.Repeat("x", 4097)} {
		bad := submit(body)
		bad.Cookie = cookie
		if r := b.Handle(bad); r.Code < 400 || r.Action != nil {
			t.Fatalf("accepted invalid form: %+v", r)
		}
	}
	q := submit("vote=Blue+shades")
	q.Cookie = cookie
	q.Site = "cross-site"
	if b.Handle(q).Code != 403 {
		t.Fatal("cross site")
	}
	q.Site = "same-origin"
	q.Preview = true
	if b.Handle(q).Code != 405 {
		t.Fatal("preview accepted vote")
	}
	q.Preview = false
	q.ContentType = "text/plain"
	if b.Handle(q).Code != 415 || len(b.readers[b.key(cookie)].Posts) > 0 {
		t.Fatal("accepted an invalid request")
	}
	q.ContentType = "application/x-www-form-urlencoded"
	first := b.Handle(q)
	if first.Action == nil || first.Action.Kind != "Vote" {
		t.Fatal("vote ignored")
	}

	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if b.Handle(q).Code != 409 {
				t.Error("accepted a repeat vote")
			}
		})
	}
	wg.Wait()
	if b.votes[0] != 1 {
		t.Fatal("incorrect tally")
	}
	for range maxReaders + 10 {
		q.Cookie = inviteReader(t, &b)
	}
	if len(b.readers) != maxReaders {
		t.Fatal("reader cap")
	}
}

func TestMagazineArchive(t *testing.T) {
	if len(members) != 32 {
		t.Fatal("member directory")
	}
	seen := map[string]bool{}
	for _, a := range archive {
		if seen[a.ID] || len(a.Messages) < 2 {
			t.Fatal(a.ID)
		}
		seen[a.ID] = true
	}
	var b Board
	for id, claim := range map[string]string{"superteen": "15 by 21", "j14": "fingertip fortune teller", "trade": "pages 60 and 61", "starlake": "July 11"} {
		body := b.Handle(Request{Preview: true, Method: "GET", Target: "/forum/?topic=" + id}).Body
		if !strings.Contains(body, claim) {
			t.Error(id)
		}
	}
	q := submit("name=Tape98&text=I+got+Justin&topic=j14")
	q.Cookie = inviteReader(t, &b)
	if b.Handle(q).Code != 303 {
		t.Fatal("failed to reply")
	}
	get := Request{Method: "GET", Target: "/forum/?topic=j14", Cookie: q.Cookie, IP: q.IP}
	if strings.Contains(b.Handle(get).Body, "glued it shut") {
		t.Fatal("instant answer")
	}
	b.readers[b.key(q.Cookie)].Posts[0].Posted = time.Now().Add(-time.Minute)
	if p := b.Handle(get); p.Action != nil || strings.Count(p.Body, "glued it shut") != 1 {
		t.Fatal("missing delayed member reply")
	}
	for _, color := range []string{"Pink", "Blue", "Red", "Green"} {
		for _, n := range "12345678" {
			get.Target = "/forum/?game=" + color + "&flap=" + string(n)
			r := b.Handle(get)
			if strings.Contains("1256", string(n)) == (color == "Blue" || color == "Pink") {
				if r.Code != 200 || r.Reveal != "fortune" || !strings.Contains(r.Body, "Justin Timberlake!") || strings.Contains(r.Body, "<del>JC") != (n == '8') {
					t.Fatal(get.Target)
				}
			} else if r.Code != 404 {
				t.Fatal("impossible choice")
			}
		}
	}
}

func TestInnPersonalReplies(t *testing.T) {
	for text, want := range map[string]string{
		"does ne1 know if theres a repeat? my mom taped ER over the last 10 mins :(": "TAXES 97",
		"where are the taxes?":         "DO NOT TOUCH",
		"any POSTERS??":                "eyebrow",
		"the printer is broken":        "librarian",
		"i got tickets":                "PARTIAL VIEW",
		"blue shades":                  "dentist",
		"mom picked up the phone line": "forehead",
		"I am a posterity enthusiast":  "mint on ur pillow",
	} {
		got := replyTo(contribution{Topic: "first", Msg: message{Text: text + " <private>"}})
		if !strings.Contains(got.Text, want) || strings.Contains(got.Text, "<private>") {
			t.Errorf("%q: %s", text, got.Text)
		}
	}
	now := time.Now()
	r := reader{Posts: []contribution{{Posted: now, Topic: "first"}, {Posted: now.Add(10 * time.Second), Topic: "first"}}}
	if r.answeredPost("first", now.Add(54*time.Second)) != -1 || r.answeredPost("first", now.Add(55*time.Second)) != 1 {
		t.Fatal("correction should delay the reply")
	}
	r.Posts = append(r.Posts, contribution{Topic: "first", Posted: now.Add(time.Minute)})
	if r.answeredPost("first", now.Add(2*time.Minute)) != 1 {
		t.Fatal("later message replaced the original reply")
	}
}

func TestInnReturnOnce(t *testing.T) {
	var b Board
	q := submit("name=TapeDeck&topic=first&text=last+10+mins")
	q.Cookie = inviteReader(t, &b)
	if b.Handle(q).Step != "post" || b.Handle(q).Step != "" {
		t.Fatal("only the first post counts")
	}
	req := Request{Method: "GET", IP: q.IP, Cookie: q.Cookie, Target: "/forum/?topic=first"}
	if got := b.Handle(req); got.Step != "" || !strings.Contains(got.Body, "Check 4 replies") {
		t.Fatal("missing invitation to check back")
	}
	r := b.readers[b.key(req.Cookie)]
	for i := range r.Posts {
		r.Posts[i].Posted = time.Now().Add(-time.Minute)
	}
	for _, url := range []string{"/forum/", "/forum/?topic=wakeup", "/forum/?photo=blue", "/forum/?topic=first&game=Blue"} {
		other := req
		other.Target = url
		if b.Handle(other).Step != "" {
			t.Errorf("%q counted as a return", url)
		}
	}
	head := req
	head.Method = "HEAD"
	if b.Handle(head).Step != "" {
		t.Fatal("HEAD counted")
	}
	got := make(chan Response, 8)
	for range 8 {
		go func() { got <- b.Handle(req) }()
	}
	count := 0
	for range 8 {
		res := <-got
		if res.Step == "return" {
			count++
		}
		if !strings.Contains(res.Body, "TAXES 97") || res.Action != nil {
			t.Fatal("wrong response")
		}
	}
	if count != 1 {
		t.Fatalf("got %d return events", count)
	}
}

func TestMilestoneAliases(t *testing.T) {
	var b Board
	v := Visit{IP: "192.0.2.1"}
	now := time.Now()
	v.Cookie, _, _ = strings.Cut(b.Visit(v, 0, now).Cookie, ";")
	v.Head = true
	if b.Visit(v, 1, now).Step != "" {
		t.Fatal("HEAD")
	}
	v.Head = false
	for i, step := range []int{1, 1, 1, 2, 2, 3, 4} {
		if got := b.Visit(v, step, now).Step; got != map[int]string{0: "first", 3: "next"}[i] {
			t.Fatalf("read %d: %s", i, got)
		}
	}
}

func TestInnMailbox(t *testing.T) {
	var b Board
	q := submit("name=VCR99&topic=first&text=missed+the+end")
	q.Cookie = inviteReader(t, &b)
	r := b.readers[b.key(q.Cookie)]
	read := func(path string) Response {
		return b.Handle(Request{Method: "GET", IP: q.IP, Cookie: q.Cookie, Target: "/forum/" + path})
	}
	if read("?photo=blue").Opened || read("?topic=bad").Opened || !read("?members").Opened || read("").Opened {
		t.Fatal("first page accounting")
	}
	if b.Handle(q).Code != 303 {
		t.Fatal("first post")
	}
	q.Body = "name=VCR99&room=Photo+swaps&title=Double+prints+%3C3&text=plz"
	if b.Handle(q).Code != 303 {
		t.Fatal("second post")
	}
	if strings.Contains(read("").Body, "u got mail!!") || strings.Contains(read("?topic=wakeup").Body, "Thanx, VCR99") {
		t.Fatal("premature notice")
	}
	for i := range r.Posts {
		r.Posts[i].Posted = time.Now().Add(-time.Minute)
	}
	if page := read(""); page.Step != "" || !strings.Contains(page.Body, "Double prints &lt;3") || !strings.Contains(page.Body, "?topic=post2#newmail") {
		t.Fatal("missing subject or wrong order")
	}
	if page := read("?topic=post2"); page.Step != "return" || !strings.Contains(page.Body, "the drugstore") || !strings.Contains(page.Body, `id="newmail"`) || !strings.Contains(page.Body, "?topic=first#newmail") {
		t.Fatal("first return and next letter")
	}
	if page := read("?topic=first"); page.Step != "" || strings.Contains(page.Body, "u got mail!!") || !strings.Contains(page.Body, "TAXES 97") {
		t.Fatal("second read")
	}
	if strings.Contains(read("").Body, "u got mail!!") {
		t.Fatal("read mail reappeared")
	}
}
