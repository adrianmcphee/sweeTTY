package portal

import (
	"net/http"
	"slices"
	"strings"

	"sweetty/internal/event"
	"sweetty/internal/fanclub"
)

const clubLimit = 48

type clubPost struct {
	event.BoardAction
	IP       string `json:"ip"`
	Protocol string `json:"protocol,omitempty"`
	Session  string `json:"session"`
	Time     string `json:"time"`
	Recorded bool   `json:"recorded"`
}

// These counters describe once-only milestones, never page views. The
// board counts within its private reader state, so no visitor ID is logged.
type journey struct {
	First    int `json:"first"`
	Next     int `json:"next"`
	Invited  int `json:"invited"`
	Opened   int `json:"opened"`
	Posted   int `json:"posted"`
	Returned int `json:"returned"`
}

// Keep route-specific windows so a busy web log never displaces the
// last terminal message. Stage keys are fixed below, never supplied by a visitor.
type clubBook struct {
	clubProj
	web, console clubProj
}

func terminalEntry(e event.Entry) bool {
	return e.Protocol == "ssh" || e.Protocol == "telnet" || e.Data == "terminal"
}

func (b *clubBook) fold(e event.Entry) {
	if !strings.HasPrefix(e.Event, "BOARD_") {
		return
	}
	b.clubProj.fold(e)
	if terminalEntry(e) {
		b.console.fold(e)
	} else {
		b.web.fold(e)
	}
}

var stageLabels = map[string]string{
	"first":    "First reveal",
	"next":     "Second distinct reveal",
	"invited":  "Earned an invitation",
	"opened":   "Opened The Just-Inn",
	"posted":   "First contribution",
	"returned": "Reopened a thread with a reply",
}

func latest(list []clubPost, item clubPost) []clubPost {
	if len(list) == clubLimit {
		list = slices.Delete(list, 0, 1)
	}
	return append(list, item)
}

type clubProj struct {
	stages   map[string][]clubPost
	Web      journey    `json:"web"`
	Console  journey    `json:"console"`
	Trail    int        `json:"trail"`
	Return   int        `json:"return"`
	Terminal int        `json:"terminal"`
	Opened   int        `json:"opened"`
	Topics   int        `json:"topics"`
	Replies  int        `json:"replies"`
	Votes    int        `json:"votes"`
	Recent   []clubPost `json:"recent"`
}

func (c *clubProj) total() int { return c.Topics + c.Replies + c.Votes }

func (c *clubProj) fold(e event.Entry) {
	j := &c.Web
	if terminalEntry(e) {
		j = &c.Console
	}
	stage := ""
	switch e.Event {
	case "BOARD_STEP":
		switch e.Data {
		case "first":
			j.First++
			stage = "first"
		case "next":
			j.Next++
			stage = "next"
		case "post":
			j.Posted++
			stage = "posted"
		case "return":
			j.Returned++
			stage = "returned"
		}
	case "BOARD_INVITE":
		j.Invited++
		stage = "invited"
		switch e.Data {
		case "trail":
			c.Trail++
		case "return":
			c.Return++
		case "terminal":
			c.Terminal++
		}
	case "BOARD_OPEN":
		j.Opened++
		c.Opened++
		stage = "opened"
	}
	if stage != "" {
		if c.stages == nil {
			c.stages = make(map[string][]clubPost)
		}
		c.stages[stage] = latest(c.stages[stage], clubPost{
			BoardAction: event.BoardAction{Kind: "Milestone", Title: stageLabels[stage]},
			IP:          srcOf(e), Protocol: e.Protocol, Session: e.Session, Time: e.Time,
		})
		return
	}
	if e.Event != "BOARD_POST" || e.Board == nil {
		return
	}
	switch e.Board.Kind {
	case "Topic":
		c.Topics++
	case "Reply":
		c.Replies++
	case "Vote":
		c.Votes++
	default:
		return
	}
	c.Recent = latest(c.Recent, clubPost{BoardAction: *e.Board, IP: srcOf(e), Protocol: e.Protocol, Session: e.Session, Time: e.Time})
}

func (p *Portal) clubActivity(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	route, stage := q.Get("route"), q.Get("stage")
	if (route != "" && route != "all" && route != "web" && route != "console") || (stage != "" && stageLabels[stage] == "") {
		http.Error(w, "Unknown board filter", http.StatusBadRequest)
		return
	}
	p.store.mu.Lock()
	p.syncStoreLocked()
	out := p.store.club.clubProj
	switch route {
	case "web":
		out = p.store.club.web
	case "console":
		out = p.store.club.console
	}
	if stage != "" {
		out.Recent = out.stages[stage]
	}
	out.stages = nil
	out.Recent = slices.Clone(out.Recent)
	p.store.mu.Unlock()

	slices.Reverse(out.Recent)
	ids := make([]string, 0, len(out.Recent))
	for _, a := range out.Recent {
		ids = append(ids, a.Session)
	}
	recorded := p.recordedOf(ids)
	for i, a := range out.Recent {
		out.Recent[i].Recorded = slices.Contains(recorded, a.Session)
	}
	writeJSON(w, http.StatusOK, out)
}

// Use a separate, empty board. The preview has no access to the listener,
// its cookies or the operator's captured submissions.
func previewClub(w http.ResponseWriter, r *http.Request) {
	var b fanclub.Board
	resp := b.Handle(fanclub.Request{Method: r.Method, Target: r.URL.RequestURI(), Preview: true})
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	writeData(w, resp.Code, resp.Type, []byte(resp.Body))
}

// webHint counts ordinary product clues too. Never infer a vulnerability
// from a request, or turn a supplied path into a new counter key.
func webHint(e event.Entry) string {
	path, _, _ := strings.Cut(e.Path, "?")
	path = strings.ToLower(path)
	switch {
	case strings.HasPrefix(path, "/_layouts/"), strings.HasPrefix(path, "/_vti_bin/"):
		return "SharePoint"
	case strings.HasSuffix(path, ".aspx"), strings.HasSuffix(path, ".ashx"):
		return "ASP.NET"
	case strings.HasPrefix(path, "/rest/api/2/serverinfo"), strings.HasPrefix(path, "/secure/dashboard.jspa"), strings.HasPrefix(path, "/jira/"):
		return "Jira"
	case strings.HasPrefix(path, "/core/install.php"), strings.HasPrefix(path, "/sites/default/"):
		return "Drupal"
	case strings.HasPrefix(path, "/_next/"), e.Headers["rsc"] == "1", e.Headers["next-action"] != "":
		return "React / Next.js"
	case strings.HasPrefix(path, "/wp-"), path == "/xmlrpc.php":
		return "WordPress"
	case path == "/api/tags", path == "/api/generate", path == "/api/chat":
		return "Ollama"
	case strings.HasPrefix(path, "/_cluster/"), strings.HasPrefix(path, "/_cat/"), path == "/_search", path == "/fanclub-1999/_search":
		return "Elasticsearch"
	}
	return ""
}
