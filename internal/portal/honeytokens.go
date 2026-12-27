package portal

import (
	"maps"
	"net/http"
	"sort"
	"time"
)

const recentRevealLimit = 32

type recentReveal struct {
	Time     string `json:"time"`
	IP       string `json:"ip"`
	Session  string `json:"session"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Token    string `json:"token"`
	Recorded bool   `json:"recorded"`
}

// honeytokenSource is one attacker's interaction with the planted baits: who
// they are, where they resolved to, how many times they tripped a token, and
// over what window. Country and scope come from the portal-plane resolver, never
// from the honeypot process.
type honeytokenSource struct {
	IP              string   `json:"ip"`
	Country         string   `json:"country,omitempty"`
	Scope           string   `json:"scope"`
	Count           int      `json:"count"`
	FirstSeen       string   `json:"first_seen"`
	LastSeen        string   `json:"last_seen"`
	Sessions        []string `json:"sessions"`
	Tokens          []string `json:"tokens"`
	Steps           [4]bool  `json:"steps"`
	Ordered         int      `json:"ordered,omitempty"`
	LastTrailMs     int64    `json:"last_trail_ms,omitempty"`
	progress        int
	startMs, lastMs int64
}

// noteStep measures ordered requests under the same IP, independently of
// the all-time set. Repeated requests for a step do not advance the clock.
func (s *honeytokenSource) noteStep(step int, ms int64) {
	if ms <= 0 || ms < s.lastMs || ms-s.startMs > (10*time.Minute).Milliseconds() {
		s.progress = 0
	}
	s.lastMs = ms
	if ms <= 0 || step == s.progress {
		return
	}
	if step == 1 {
		s.progress = 1
		s.startMs = ms
		return
	}
	if step != s.progress+1 {
		s.progress = 0
		return
	}
	s.progress = step
	if step == len(s.Steps) {
		s.Ordered++
		s.LastTrailMs = ms - s.startMs
		s.progress = 0
	}
}

// honeytokens serves every HONEYTOKEN event as per-source rows plus headline
// totals, so an operator can see at a glance how often a bait (the fake vault,
// or an image viewer pointed at a bait file) was triggered and from where. This
// is the analytics view the bait exists to feed. The rows come from the
// incremental projection (store.go), folded once per log line rather than per
// request.
func (p *Portal) honeytokens(w http.ResponseWriter, _ *http.Request) {
	p.store.mu.Lock()
	p.syncStoreLocked()
	h := &p.store.ht

	sources := make([]honeytokenSource, 0, len(h.order))
	for _, src := range h.order {
		sources = append(sources, *h.bySrc[src])
	}
	total := h.total
	steps, complete := h.steps, h.complete
	capped, tokensCapped := h.sourcesCapped, h.tokensCapped
	byToken := maps.Clone(h.byToken)
	recent := make([]recentReveal, min(recentRevealLimit, total))
	for i := range recent {
		recent[i] = h.recent[(total-1-i)%recentRevealLimit]
	}
	// Session and token lists are append-only. The copied slice headers
	// freeze their lengths while a later request folds new events.
	p.store.mu.Unlock()

	ids := make([]string, len(recent))
	for i, r := range recent {
		ids[i] = r.Session
	}
	recorded := map[string]bool{}
	for _, id := range p.recordedOf(ids) {
		recorded[id] = true
	}
	for i := range recent {
		recent[i].Recorded = recorded[recent[i].Session]
	}
	// Busiest sources first, breaking ties by most recent activity so a fresh hit
	// surfaces over an equally-busy stale one.
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].Count != sources[j].Count {
			return sources[i].Count > sources[j].Count
		}
		return sources[i].LastSeen > sources[j].LastSeen
	})

	if byToken == nil {
		byToken = map[string]int{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sources":          sources,
		"total":            total,
		"step_sources":     steps,
		"complete_sources": complete,
		"recent":           recent,
		"sources_capped":   capped,
		"tokens_capped":    tokensCapped,
		"unique_srcs":      len(sources),
		"by_token":         byToken,
		"geo_active":       p.geo.Loaded() > 0,
	})
}
