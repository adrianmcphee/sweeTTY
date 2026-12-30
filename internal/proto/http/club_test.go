package http

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sweetty/internal/event"
)

func clubServer(t *testing.T, style string) (int, string) {
	path := filepath.Join(t.TempDir(), "events.log")
	lg, err := event.New(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })
	return startServer(t, New(nil, testPersona(), style), lg), path
}

func TestBoardLoopback(t *testing.T) {
	for _, style := range []string{"wordpress", "tomcat", "nginx-static"} {
		t.Run(style, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.log")
			lg, err := event.New(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { lg.Close() })
			pr := New(nil, testPersona(), style).(*Protocol)
			var seconds atomic.Int64
			start := time.Now()
			pr.clock = func() time.Time { return start.Add(time.Duration(seconds.Load()) * time.Second) }
			pr.sleep = func(time.Duration) {}
			port := startServer(t, pr, lg)
			cookie := ""
			get := func(path string) string {
				return roundtrip(t, port, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\nAccept: text/html\r\nCookie: "+cookie+"\r\n\r\n")
			}
			for _, route := range []string{"/", "/robots.txt", "/forum/", "/bbs", "/forum/?photo=blue", "/forum/?topic=j14", "/forum/?game=Red&flap=8", "/forum/?find=%ff", "/guestbook"} {
				page := get(route)
				if strings.HasPrefix(route, "/forum/") && !strings.Contains(page, " 404 ") {
					t.Fatal("uninvited page must be missing", route)
				}
				if strings.Contains(page, "The Just-Inn") || strings.Contains(page, "/forum/") || strings.Contains(page, "303 See Other") {
					t.Fatal("unexpected invitation", route)
				}
			}
			if denied := roundtrip(t, port, "POST /forum/ HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 16\r\n\r\nvote=Blue+shades"); strings.Contains(denied, "303 See Other") {
				t.Fatal("uninvited ballot")
			}
			for i, route := range []string{"/.env", "/.env.bak", "/backup.sql", "/backup.zip", "/remote.bak", "/.env.save", "/backup.sql.gz", "/photos.zip", "/.env.old"} {
				seconds.Store(int64(i) * 20)
				page := get(route)
				if strings.Contains(page, "/guestbook") != (i == 8) || strings.Contains(page, "/forum/") {
					t.Fatal("wrong invite step", i)
				}
				if _, suffix, ok := strings.Cut(page, "Set-Cookie: "); ok {
					cookie, _, _ = strings.Cut(suffix, ";")
				}
			}
			if !strings.Contains(get("/guestbook"), "Location: /forum/") {
				t.Fatal("missing invitation link")
			}
			page := get("/forum/")
			if !strings.Contains(page, "The Just-Inn") || !strings.Contains(page, "frame-ancestors 'none'") || strings.Contains(page, "Set-Cookie:") {
				t.Fatal("invalid index")
			}
			if !strings.Contains(page, "img-src data:") || strings.Contains(page, "?photo=") || !strings.Contains(page, "data:image/jpeg;base64,") {
				t.Fatal("missing bundled portraits")
			}
			if pic := get("/forum/?photo=blue"); !strings.Contains(pic, "private, no-store") || !strings.Contains(pic, "image/jpeg") {
				t.Fatal("private photo cache policy")
			}
			msg := "name=TapeDeck&topic=j14&text=Hello"
			post := func(n int) string {
				return roundtrip(t, port, fmt.Sprintf("POST /forum/ HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nCookie: %s\r\n\r\n%s", n, cookie, msg))
			}
			if !strings.Contains(post(len(msg)+10), " 400 ") {
				t.Fatal("accepted a partial body")
			}
			if s := post(len(msg)); !strings.Contains(s, " 303 ") || !strings.Contains(s, "Location: /forum/?topic=j14#latest") {
				t.Fatal(s)
			}
			get("/forum/?game=Red&flap=8")
			steps := map[string]int{}
			posts, reveals, invites, opens := 0, 0, 0, 0
			for _, e := range readLog(t, path) {
				if e.Event == "BOARD_STEP" {
					steps[e.Data]++
				}
				if e.Headers["cookie"] != "" {
					t.Fatal("cookie retained in event")
				}
				if e.Event == "BOARD_POST" && e.Board != nil && e.Board.Text == "Hello" {
					posts++
				}
				if e.Event == "BOARD_INVITE" && e.Data == "trail" {
					invites++
				}
				if e.Event == "BOARD_OPEN" {
					opens++
				}
				if e.Event == "HONEYTOKEN" && e.Note == "web-club:fortune" && e.Command == "The Just-Inn" {
					reveals++
				}
			}
			if steps["first"] != 1 || steps["next"] != 1 || steps["post"] != 1 || len(steps) != 3 {
				t.Error(steps)
			}
			if posts != 1 || reveals != 1 || invites != 1 || opens != 1 {
				t.Fatal(posts, reveals)
			}
		})
	}
}

func TestArchiveAPIs(t *testing.T) {
	for _, tc := range []struct{ style, info, action string }{{"ollama", "/api/tags", "/api/chat"}, {"elasticsearch", "/_cluster/health", "/_search"}} {
		port, path := clubServer(t, tc.style)
		query := func(method, target string) string {
			return roundtrip(t, port, method+" "+target+" HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nsecret")
		}
		for _, raw := range []string{query("GET", tc.info), query("POST", tc.action)} {
			_, body, _ := strings.Cut(raw, "\r\n\r\n")
			if !strings.Contains(raw, " 200 ") || !json.Valid([]byte(body)) || strings.Contains(raw, "secret") {
				t.Fatal(raw)
			}
		}
		if !strings.Contains(query("PUT", tc.info), " 404 ") {
			t.Fatal("write allowed")
		}
		query("HEAD", tc.action)
		count := 0
		for _, e := range readLog(t, path) {
			if e.Event == "HONEYTOKEN" && e.Note == "web-api:"+tc.style {
				count++
			}
		}
		if count != 1 {
			t.Fatal(tc.style, count)
		}
	}
}

func TestColdBackupProbes(t *testing.T) {
	port, path := clubServer(t, "wordpress")
	for _, extra := range []string{"Sec-Fetch-Site: cross-site", "Purpose: prefetch", "Sec-Purpose: prefetch;prerender", "Sec-Fetch-Dest: image"} {
		for _, target := range []string{"/.env", "/.env.bak"} {
			page := roundtrip(t, port, "GET "+target+" HTTP/1.1\r\nHost: local\r\nAccept: text/html\r\n"+extra+"\r\n\r\n")
			if strings.Contains(page, "Set-Cookie: sid_") || strings.Contains(page, "Justin") || strings.Contains(page, "/guestbook") {
				t.Fatal("probe received progress", extra)
			}
		}
	}
	for _, e := range readLog(t, path) {
		if e.Event == "HONEYTOKEN" || e.Event == "BOARD_INVITE" {
			t.Fatal("probe counted", e.Event)
		}
	}
}
