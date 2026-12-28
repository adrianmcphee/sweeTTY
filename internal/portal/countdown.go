package portal

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"sweetty/internal/event"
	"sweetty/internal/shell/loot"
)

// Only the first occurrence of each action earns a cue. Store no command
// text, arguments, URLs, credentials or filenames in the countdown.
const (
	commandCue = iota
	downloadCue
	execCue
	dropperCue
	voteCue
	boardCue
	justinCue
	cueCount
)

var cueNames = [cueCount]string{"Command", "Download attempt", "Execution attempt", "Dropper", "Fan club vote", "Fan club post", "JT reveal"}

// Map a few exact command verbs to fixed labels. Never retain a substring
// of the original line, which can include passwords or a long payload.
func commandTopic(line string) string {
	verb, _, _ := strings.Cut(strings.TrimSpace(line), " ")
	switch verb {
	case "id", "whoami", "groups":
		return "Identity"
	case "pwd", "cd", "ls", "find":
		return "Files"
	case "cat", "head", "tail", "less", "more":
		return "Read"
	case "ps", "top", "kill", "killall":
		return "Processes"
	case "uname", "uptime", "df", "free", "lscpu":
		return "System"
	case "netstat", "ss", "ip", "ifconfig", "ping":
		return "Network"
	case "wallet", "balances", "bw", "vault", "balance":
		return "Secrets"
	}
	return ""
}

type moments struct {
	topics []string
	first  [cueCount]int64
	reveal string
}

func (m *moments) observe(e event.Entry, ms int64) {
	var kind int
	switch e.Event {
	case "COMMAND":
		if e.Note == "ssh-env" || e.Note == "ssh-subsystem" {
			return
		}
		kind = commandCue
		if len(m.topics) < 4 {
			if topic := commandTopic(e.Command); topic != "" && !slices.Contains(m.topics, topic) {
				m.topics = append(m.topics, topic)
			}
		}
	case "DOWNLOAD_ATTEMPT":
		kind = downloadCue
	case "EXEC_ATTEMPT":
		kind = execCue
	case "DROPPER":
		kind = dropperCue
	case "BOARD_POST":
		if e.Board == nil {
			return
		}
		switch e.Board.Kind {
		case "Vote":
			kind = voteCue
		case "Topic", "Reply":
			kind = boardCue
		default:
			return
		}
	case "HONEYTOKEN":
		kind = justinCue
	default:
		return
	}
	if m.first[kind] != 0 || ms <= 0 {
		return
	}
	m.first[kind] = ms
	if kind == justinCue {
		switch {
		case e.Note == "vault:wallet", e.Note == "vault:balance", e.Note == "vault:balances", e.Note == "vault:bw":
			m.reveal = "Wallet"
		case strings.HasPrefix(e.Note, "vault:"):
			m.reveal = "Vault"
		case strings.HasPrefix(e.Note, "jt-reveal:wp-admin"):
			m.reveal = "WordPress"
		case e.Note == "web-club:fortune":
			m.reveal = "Fortune"
		case e.Note == "web-club:photo":
			m.reveal = "Exclusive"
		case e.Note == "web-api:ollama":
			m.reveal = "Ollama"
		case e.Note == "web-api:elasticsearch":
			m.reveal = "Elasticsearch"
		case strings.HasPrefix(e.Note, "web-backup:"):
			if card := loot.Lookup(strings.TrimPrefix(e.Note, "web-backup:")); card != nil {
				m.reveal = card.Name
			}
		}
	}
}

type cue struct {
	Label string `json:"label"`
	At    int64  `json:"at_ms"`
}

type pick struct {
	Topics    []string `json:"topics,omitempty"`
	ID        string   `json:"id"`
	IP        string   `json:"ip"`
	Protocol  string   `json:"protocol"`
	Port      int      `json:"port"`
	End       int64    `json:"end_ms"`
	Duration  int64    `json:"duration_ms"`
	Commands  int      `json:"commands"`
	Cues      []cue    `json:"cues"`
	Highlight int      `json:"highlight"`
	Reveal    string   `json:"reveal,omitempty"`
	Recorded  bool     `json:"recorded"`
	score     int
}

// Keep one session per IP per chart. A discarded pick can never move up
// again, since a replacement must outrank it and charts reset at midnight.
type chart []pick

func (c *chart) offer(next pick) {
	at := 0
	for i, old := range *c {
		if old.score > next.score || old.score == next.score && old.End >= next.End {
			if old.IP == next.IP {
				return
			}
			at++
		} else if old.IP == next.IP {
			*c = slices.Delete(*c, i, i+1)
			break
		}
	}
	if at >= 10 {
		return
	}
	if len(*c) == 10 {
		*c = (*c)[:9]
	}
	*c = slices.Insert(*c, at, next)
}

type lineup struct {
	date                        string
	all, jt, commands, payloads chart
}

type countdown [2]lineup

func (c *countdown) finish(a *liveAgg, e event.Entry) {
	if !a.started || a.ip == "" || !safeID(e.Session) || a.cuts.first == [cueCount]int64{} {
		return
	}
	end := entryMs(e)
	date := time.UnixMilli(end).UTC().Format(time.DateOnly)
	today := time.Now().UTC()
	if date != today.Format(time.DateOnly) && date != today.AddDate(0, 0, -1).Format(time.DateOnly) {
		return
	}
	// Alternate slots by UTC day. Interleaved ends across midnight are fine.
	board := &c[(end/86400000)%2]
	if board.date != date {
		*board = lineup{date: date}
	}
	p := pick{
		ID: e.Session, IP: a.ip, Protocol: a.proto, Port: e.Port,
		End: end, Duration: max(0, end-a.firstMs), Commands: a.cmds,
		Reveal: a.cuts.reveal, Topics: a.cuts.topics,
	}
	if e.DurationMs > 0 {
		p.Duration = e.DurationMs
	}
	// Variety wins, then command depth (capped), then recency. A reveal
	// beats a single command. A signed post also edges out a reveal.
	p.score = min(a.cmds, 9)
	var highlight cue
	for kind, ms := range a.cuts.first {
		if ms == 0 {
			continue
		}
		highlight = cue{cueNames[kind], min(p.Duration, max(0, ms-a.firstMs))}
		p.Cues = append(p.Cues, highlight)
		p.score += 20
	}
	if a.cuts.first[justinCue] > 0 {
		p.score += 10
	}
	if a.cuts.first[boardCue] > 0 {
		p.score += 11
	}
	slices.SortStableFunc(p.Cues, func(x, y cue) int { return cmp.Compare(x.At, y.At) })
	p.Highlight = slices.Index(p.Cues, highlight)
	board.all.offer(p)
	if a.cuts.first[justinCue] > 0 {
		board.jt.offer(p)
	}
	if a.cuts.first[commandCue] > 0 {
		board.commands.offer(p)
	}
	if a.cuts.first[downloadCue] > 0 || a.cuts.first[execCue] > 0 || a.cuts.first[dropperCue] > 0 {
		board.payloads.offer(p)
	}
}

func (p *Portal) countdown(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	day := time.Now().UTC()
	if q.Get("day") == "yesterday" {
		day = day.AddDate(0, 0, -1)
	}
	date := day.Format(time.DateOnly)
	out := chart{}
	p.store.mu.Lock()
	p.syncStoreLocked()
	for _, board := range p.store.live.charts {
		if board.date != date {
			continue
		}
		switch q.Get("show") {
		case "jt":
			out = append(out, board.jt...)
		case "commands":
			out = append(out, board.commands...)
		case "payloads":
			out = append(out, board.payloads...)
		default:
			out = append(out, board.all...)
		}
	}
	p.store.mu.Unlock()

	// Recordings can expire independently of the event log.
	ids := make([]string, len(out))
	for i, x := range out {
		ids[i] = x.ID
	}
	recorded := p.recordedOf(ids)
	for i := range out {
		out[i].Recorded = slices.Contains(recorded, out[i].ID)
		out[i].Port = p.publicPort(out[i].Port)
	}
	writeJSON(w, http.StatusOK, map[string]any{"date": date, "picks": out})
}

func (p *Portal) publicPort(port int) int {
	for _, lc := range p.cfg.Listeners {
		if lc.Port == port && lc.PublicPort > 0 {
			return lc.PublicPort
		}
	}
	return port
}
