package portal

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sweetty/internal/config"
	"sweetty/internal/event"
)

// TestNoAuthServesDashboardDirectly proves the loopback topology: the portal has
// no application auth, so the root serves the dashboard rather than a login page,
// every data endpoint answers openly with no cookie, and nothing sets a session
// cookie. The SSH tunnel to the loopback bind is the only authenticator.
func TestNoAuthServesDashboardDirectly(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sweetty.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lg, err := event.New(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lg.Close() })

	p := New(config.Config{LogFile: logPath}, lg)
	eng := p.engine()

	wRoot := httptest.NewRecorder()
	eng.ServeHTTP(wRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	if wRoot.Code != http.StatusOK {
		t.Fatalf("GET / status %d, want 200", wRoot.Code)
	}
	body := wRoot.Body.String()
	if !strings.Contains(body, "Live feed") {
		t.Fatal("root did not serve the dashboard")
	}
	if strings.Contains(body, `name="a"`) || strings.Contains(body, `name="b"`) {
		t.Fatal("root served a login page; the portal must have no application auth")
	}
	if len(wRoot.Result().Cookies()) != 0 {
		t.Fatal("the dashboard set a cookie; the portal must be stateless with no session")
	}

	// Every dashboard data route answers directly, with no cookie and no redirect
	// to a login surface.
	for _, path := range []string{
		"/dashboard",
		"/dashboard/log",
		"/dashboard/overview",
		"/dashboard/honeytokens",
		"/dashboard/consoles",
		"/dashboard/recordings",
		"/dashboard/ip/1.2.3.4",
		"/dashboard/session/x",
	} {
		w := httptest.NewRecorder()
		eng.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Errorf("GET %s without cookie: status %d, want 200 (no auth)", path, w.Code)
		}
		if loc := w.Header().Get("Location"); loc != "" {
			t.Errorf("GET %s redirected to %q; there must be no login redirect", path, loc)
		}
	}
}

func TestTunnelBoundary(t *testing.T) {
	p := newTestPortal(t)
	p.cfg.PortalBind = "0.0.0.0"
	if err := p.Start(); err == nil {
		t.Fatal("accepted wildcard bind")
	}
	handler := p.tunnelHandler()
	for _, tc := range []struct {
		host, origin, site string
		want               int
	}{
		{"localhost:9188", "http://localhost:9188", "same-origin", 200},
		{"127.0.0.1:8888", "", "none", 200},
		{"[::1]:8888", "", "", 200},
		{"example.org:8888", "", "same-origin", 403},
		{"localhost.example.org", "", "", 403},
		{"localhost:8888", "http://localhost:1234", "", 403},
		{"localhost:8888", "", "cross-site", 403},
		{"localhost:8888", "null", "", 403},
	} {
		r := httptest.NewRequest("GET", "/dashboard/overview", nil)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want || (tc.want == 200 && w.Header().Get("Cache-Control") != "no-store") {
			t.Errorf("%+v: status %d, headers %v", tc, w.Code, w.Header())
		}
	}
}
