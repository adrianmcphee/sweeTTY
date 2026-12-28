package http

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sweetty/internal/event"
	"testing"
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
			port, path := clubServer(t, style)
			get := func(path string) string {
				return roundtrip(t, port, "GET "+path+" HTTP/1.1\r\nHost: localhost\r\n\r\n")
			}
			if !strings.Contains(get("/robots.txt"), "/forum/") {
				t.Fatal("missing board")
			}
			page := get("/forum/")
			if !strings.Contains(page, "Just Justin") || !strings.Contains(page, "frame-ancestors 'none'") || strings.Contains(page, "Set-Cookie:") {
				t.Fatal("invalid index")
			}
			msg := "name=TapeDeck&topic=j14&text=Hello"
			post := func(n int) string {
				return roundtrip(t, port, fmt.Sprintf("POST /forum/ HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nCookie: private=visitor-cookie\r\n\r\n%s", n, msg))
			}
			if !strings.Contains(post(len(msg)+10), " 400 ") {
				t.Fatal("accepted a partial body")
			}
			if s := post(len(msg)); !strings.Contains(s, " 303 ") || !strings.Contains(s, "Set-Cookie: jj99") || !strings.Contains(s, "Location: /forum/?topic=j14#latest") {
				t.Fatal(s)
			}
			get("/forum/?game=Red&flap=8")
			posts, reveals := 0, 0
			for _, e := range readLog(t, path) {
				if e.Headers["cookie"] != "" {
					t.Fatal("cookie retained in event")
				}
				if e.Event == "BOARD_POST" && e.Board != nil && e.Board.Text == "Hello" {
					posts++
				}
				if e.Event == "HONEYTOKEN" && e.Note == "web-club:fortune" {
					reveals++
				}
			}
			if posts != 1 || reveals != 1 {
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
