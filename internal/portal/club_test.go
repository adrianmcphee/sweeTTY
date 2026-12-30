package portal

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"sweetty/internal/event"
)

func TestClubActivityAndPreview(t *testing.T) {
	p := newTestPortal(t)
	for i := range clubLimit + 2 {
		appendLog(t, p, fmt.Sprintf(`{"event":"BOARD_POST","board":{"kind":"Topic","title":"private%d","text":"<script>"},"src_ip":"192.0.2.1"}`, i))
	}
	var got clubProj
	if err := json.Unmarshal([]byte(storeGet(t, p, "/dashboard/fanclub")), &got); err != nil || len(got.Recent) != clubLimit || got.Topics != clubLimit+2 || got.Recent[0].Title != "private49" {
		t.Fatal("club projection", err)
	}
	for _, suffix := range []string{"", "?topic=first", "?topic=wakeup", "?room=Room+131", "?topic=j14", "?game=Pink&flap=1", "?pass", "?exclusive", "?members"} {
		w := dashGet(t, p, "/dashboard/fanclub/preview"+suffix)
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, "private49") || strings.Contains(body, "<form") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") {
			t.Fatal("unsafe preview", suffix)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "img-src data:") || strings.Contains(body, "?photo=") || !strings.Contains(body, "data:image/jpeg;base64,") {
			t.Fatal("preview requests external photos")
		}
		if !strings.Contains(body, "Lindsey, ur Inn Keeper") || strings.Contains(strings.ToLower(body), "preview") {
			t.Fatal("expected Lindsey’s board notice", suffix)
		}
	}
	if err := os.WriteFile(p.cfg.LogFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storeGet(t, p, "/dashboard/fanclub"), "private") {
		t.Fatal("retained after log rotation")
	}
}

func TestClubCountdown(t *testing.T) {
	p := newTestPortal(t)
	for _, kind := range []string{"SESSION_START", "BOARD_POST", "SESSION_END"} {
		e := event.Entry{Event: kind, Protocol: "http", Time: time.Now().UTC().Format(time.RFC3339Nano), Session: "fanclub99", SrcIP: "192.0.2.1"}
		if kind == "BOARD_POST" {
			e.Board = &event.BoardAction{Kind: "Reply", Name: "PRIVATE", Title: "PRIVATE", Text: "PRIVATE"}
		}
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		appendLog(t, p, string(data))
	}
	wire := storeGet(t, p, "/dashboard/countdown")
	if !strings.Contains(wire, "Fan club post") || strings.Contains(wire, "PRIVATE") {
		t.Fatal(wire)
	}
}

func TestProductHints(t *testing.T) {
	p := newTestPortal(t)
	for path, want := range map[string]string{
		"/_layouts/hello.aspx": "SharePoint", "/login.aspx": "ASP.NET", "/jira/": "Jira", "/sites/default/": "Drupal", "/_next/static/": "React / Next.js", "/wp-login.php": "WordPress", "/api/chat": "Ollama", "/_cluster/health": "Elasticsearch", "/news?next=abc.aspx": "", "/forum/": "",
	} {
		if hint := webHint(event.Entry{Path: path}); hint != want {
			t.Error(path, hint)
		}
	}
	for _, kind := range []string{"HTTP_REQUEST", "HTTP_POST"} {
		appendLog(t, p, fmt.Sprintf(`{"event":"%s","path":"/","headers":{"rsc":"1"},"src_ip":"192.0.2.1"}`, kind))
	}
	snap := p.overviewSnapshot()["web_hints"].(map[string]int)
	if len(snap) != 1 || snap["React / Next.js"] != 1 {
		t.Fatal(snap)
	}
	snap["other"] = 100
	if len(p.overviewSnapshot()["web_hints"].(map[string]int)) != 1 {
		t.Fatal("mutable snapshot")
	}
}

func TestInvitationCounts(t *testing.T) {
	p := newTestPortal(t)
	appendLog(t, p, `{"event":"BOARD_INVITE","data":"trail"}`, `{"event":"BOARD_INVITE","data":"return"}`, `{"event":"BOARD_OPEN","data":"index"}`, `{"event":"BOARD_INVITE","data":"terminal"}`, `{"event":"BOARD_OPEN","data":"terminal"}`)
	var got clubProj
	if err := json.Unmarshal([]byte(storeGet(t, p, "/dashboard/fanclub")), &got); err != nil || got.Trail != 1 || got.Return != 1 || got.Terminal != 1 || got.Opened != 2 || got.total() != 0 || len(got.Recent) != 0 {
		t.Fatal(got, err)
	}
}

func TestClubTerminalSource(t *testing.T) {
	var c clubProj
	for _, proto := range []string{"telnet", "ssh", "http"} {
		c.fold(event.Entry{Event: "BOARD_POST", Protocol: proto, Board: &event.BoardAction{Kind: "Reply"}})
		if c.Recent[len(c.Recent)-1].Protocol != proto {
			t.Fatal("missing source", proto)
		}
	}
	if c.Replies != 3 || c.Terminal != 0 {
		t.Fatal("counted an invitation for a post")
	}
}

func TestEngagementFunnel(t *testing.T) {
	p := newTestPortal(t)
	for _, proto := range []string{"http", "ssh", "telnet"} {
		for _, step := range []string{"first", "next", "post", "return", "other"} {
			appendLog(t, p, fmt.Sprintf(`{"event":"BOARD_STEP","protocol":"%s","data":"%s"}`, proto, step))
		}
		appendLog(t, p, fmt.Sprintf(`{"event":"BOARD_INVITE","protocol":"%s"}`, proto), fmt.Sprintf(`{"event":"BOARD_OPEN","protocol":"%s"}`, proto))
	}
	for range 2 {
		var got clubProj
		if err := json.Unmarshal([]byte(storeGet(t, p, "/dashboard/fanclub")), &got); err != nil || got.Web != (journey{1, 1, 1, 1, 1, 1}) || got.Console != (journey{2, 2, 2, 2, 2, 2}) || got.total() != 0 || len(got.Recent) != 0 {
			t.Fatal(err, got)
		}
	}
}
