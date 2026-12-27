package http

import (
	"strconv"
	"strings"
	"testing"

	"sweetty/internal/persona"
)

// TestWPGateLetsInPersistentGuesser checks the door opens only after enough
// attempts from one source, and that the break-in does not leak to other sources.
func TestWPGateLetsInPersistentGuesser(t *testing.T) {
	pr := New(nil, persona.Generate(), "wordpress").(*Protocol)
	src := "203.0.113.7"
	for i := 1; i < wpBreakInAfter; i++ {
		if pr.wpLetIn(src) {
			t.Fatalf("source let in on attempt %d, before the %d-attempt gate", i, wpBreakInAfter)
		}
	}
	if !pr.wpLetIn(src) {
		t.Fatalf("source not let in on attempt %d", wpBreakInAfter)
	}
	if !pr.wpBrokenIn(src) {
		t.Fatal("source should be marked broken-in once the gate opened")
	}
	if pr.wpBrokenIn("198.51.100.9") {
		t.Fatal("a different source must not inherit the break-in")
	}
}

// TestWPLoginRevealsOnlyAfterWork walks the full trap: wp-admin bounces to login
// until a source has done the work, then a successful login lands it on the
// dashboard that carries the embedded reveal.
func TestWPLoginRevealsOnlyAfterWork(t *testing.T) {
	pr := New(nil, persona.Generate(), "wordpress").(*Protocol)
	src := "203.0.113.20"
	body := "log=admin&pwd=password123&wp-submit=Log+In"

	resp, _ := pr.respondWordPress(nil, src, "GET", "/wp-admin/", "")
	if !strings.HasPrefix(resp, "HTTP/1.1 302") || !strings.Contains(resp, "Location: /wp-login.php") {
		t.Fatalf("wp-admin before break-in should redirect to login: %q", firstLine(resp))
	}
	for i := 1; i < wpBreakInAfter; i++ {
		resp, _ = pr.respondWordPress(nil, src, "POST", "/wp-login.php", body)
		if !strings.Contains(resp, "error=invalid_credentials") {
			t.Fatalf("login attempt %d should still be rejected: %q", i, firstLine(resp))
		}
	}

	resp, _ = pr.respondWordPress(nil, src, "POST", "/wp-login.php", body)
	if !strings.HasPrefix(resp, "HTTP/1.1 302") || !strings.Contains(resp, "Location: /wp-admin/") {
		t.Fatalf("the gating attempt should 302 to wp-admin: %q", firstLine(resp))
	}
	if !strings.Contains(resp, "Set-Cookie: wordpress_logged_in_") {
		t.Fatalf("a successful login should set the logged-in cookie: %q", resp)
	}

	resp, _ = pr.respondWordPress(nil, src, "GET", "/wp-admin/", "")
	if !strings.HasPrefix(resp, "HTTP/1.1 200") {
		t.Fatalf("wp-admin after break-in should be 200: %q", firstLine(resp))
	}
	if !strings.Contains(resp, "Justin Timberlake") {
		t.Fatalf("dashboard chrome is missing: %q", firstLine(resp))
	}
	if !strings.Contains(resp, jtArtBody) {
		t.Fatal("the reveal page does not contain the embedded art")
	}
}

func TestWPRevealOncePerTier(t *testing.T) {
	pr := New(nil, persona.Generate(), "wordpress").(*Protocol)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		for range wpBreakInAfter {
			pr.wpLetIn(ip)
		}
		for i := 1; i <= wpDeepAfter+2; i++ {
			preview, hit := pr.wpAdminReveal(ip, false)
			tier, fresh := pr.wpAdminReveal(ip, true)
			if hit || tier != preview || fresh != (i == 1 || i == wpDeepAfter) {
				t.Fatalf("view %d: preview %q %v, GET %q %v", i, preview, hit, tier, fresh)
			}
		}
	}
}

func TestWPVisitorBudget(t *testing.T) {
	pr := New(nil, persona.Generate(), "wordpress").(*Protocol)
	for i := 0; i <= wpTrackCap; i++ {
		for range wpBreakInAfter {
			pr.wpLetIn(strconv.Itoa(i))
		}
	}
	if len(pr.wp) != wpTrackCap || pr.wpBrokenIn("0") || !pr.wpBrokenIn(strconv.Itoa(wpTrackCap)) {
		t.Fatal("visitor budget must include successful visitors and admit new ones")
	}
}

// TestJTArtEmbedded confirms the art is compiled in and stripped to its body.
func TestJTArtEmbedded(t *testing.T) {
	if len(jtArtBody) < 1000 {
		t.Fatalf("embedded art looks too small: %d bytes", len(jtArtBody))
	}
	if !strings.Contains(jtArtBody, "<span") {
		t.Fatal("embedded art is not the colour-span document")
	}
	if strings.Contains(jtArtBody, "<head>") || strings.Contains(jtArtBody, "libcaca") {
		t.Fatal("art body should have its html/head wrapper stripped")
	}
	if len(jtBackupBody) < 1000 || !strings.Contains(jtBackupBody, "<span") {
		t.Fatalf("embedded backup art looks wrong: %d bytes", len(jtBackupBody))
	}
	if jtBackupBody == jtArtBody {
		t.Fatal("the first and deeper reveals should be different images")
	}
}

// TestWPDeepReveal checks the deeper reveal replaces the first one
// after repeated post-break-in wp-admin views.
func TestWPDeepReveal(t *testing.T) {
	pr := New(nil, persona.Generate(), "wordpress").(*Protocol)
	src := "203.0.113.40"
	for range wpBreakInAfter {
		pr.respondWordPress(nil, src, "POST", "/wp-login.php", "log=admin&pwd=x")
	}
	if !pr.wpBrokenIn(src) {
		t.Fatal("source should be broken in after the login gate")
	}
	for i := 1; i < wpDeepAfter; i++ {
		resp, _ := pr.respondWordPress(nil, src, "GET", "/wp-admin/", "")
		if !strings.Contains(resp, jtArtBody) {
			t.Fatalf("wp-admin view %d should still be the first reveal", i)
		}
	}
	resp, _ := pr.respondWordPress(nil, src, "GET", "/wp-admin/", "")
	if !strings.Contains(resp, "Justin Timberlake’s desktop") || !strings.Contains(resp, "Fan Club Member") || !strings.Contains(resp, jtBackupBody) {
		t.Fatalf("deep reveal not shown after %d views: %q", wpDeepAfter, firstLine(resp))
	}
}

func TestJustinRestoreLinks(t *testing.T) {
	pr := New(nil, persona.Generate(), "wordpress").(*Protocol)
	const ip = "192.0.2.10"
	for range wpBreakInAfter {
		pr.wpLetIn(ip)
	}
	for _, step := range []struct{ route, want string }{
		{"/wp-admin/", wpRestoreLink},
		{"/wp-admin/restore.php", wpDiskLink},
		{"/wp-admin/disk2.php", "justin_final_FINAL_frosted.jpg"},
	} {
		resp, _ := pr.respondWordPress(nil, ip, "GET", step.route, "")
		if !strings.Contains(resp, step.want) {
			t.Fatalf("missing link or image for %s", step.route)
		}
	}
}
