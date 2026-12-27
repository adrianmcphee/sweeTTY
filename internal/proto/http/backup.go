package http

import (
	"sweetty/internal/server"
	"sweetty/internal/shell/loot"
)

// Keep the backup small and self-contained. No request data enters the HTML.
var (
	backupPage = restorePage("Who’s got root?", "It’s gonna be MAAIIII.", "30 APR 2000 &nbsp; 23:59:59")
	sqlPage    = restorePage("SELECT password FROM users", "No Strings Attached.", "5 ROWS &nbsp; 0 STRINGS")
	zipPage    = restorePage("Where did passwords.txt go?", "Bye Bye Bye.", "RECYCLE BIN &nbsp; 3 ITEMS")
)

// All copy is fixed at startup. The portrait travels inside the response.
func restorePage(question, answer, status string) string {
	return `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>*NSYNC Recovery Wizard</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100svh;display:grid;place-items:center;padding:20px;background:radial-gradient(ellipse at 30% 0,#453693,#150e39 75%);color:#fff;font:16px Verdana,sans-serif}
main{width:min(100%,520px);overflow:hidden;text-align:center;border:2px solid #d5faff;border-radius:12px;background:#1a1450;box-shadow:6px 6px #090627}
header,footer{display:flex;align-items:center;justify-content:space-between;padding:11px 15px;gap:8px;font:bold 11px monospace;letter-spacing:1px}
header{background:linear-gradient(115deg,#c8ffff,#bdafff 67%,#ffb3ea);color:#24174c}
header b{font:italic 900 18px Arial,sans-serif;letter-spacing:-1px}
p{margin:23px 10px 19px;font-weight:bold}
img{display:block;width:min(70%,38vh);aspect-ratio:1;margin:auto;transform:rotate(-4deg);border:6px solid white;box-shadow:5px 5px #0e0a37}
h1{font:italic 1000 clamp(21px,6.8vw,36px)/1.1 Arial,sans-serif;letter-spacing:-1px;color:#ceffff;text-shadow:2px 3px #8e3cc8;margin:24px 6px}
footer{color:#d8ceff;border-top:1px solid #594d99;flex-wrap:wrap}
</style>
<main><header><b>*NSYNC</b> RECOVERY WIZARD</header>
<p>` + question + `</p><img alt="Justin Timberlake of *NSYNC" src="` + loot.PortraitURI() + `">
<h1>` + answer + `</h1><footer><span>RESTORE COMPLETE</span><span>` + status + `</span></footer></main></html>`
}

// The environment file is a breadcrumb. Only explicit backup reads count.
// Ordinary page visits, health checks and HEAD probes stay quiet.
func (pr *Protocol) backup(s *server.Session, method, route string) (string, bool) {
	if method != "GET" && method != "HEAD" {
		return "", false
	}
	body, ct := backupPage, "text/html; charset=utf-8"
	switch route {
	case "/.env":
		body, ct = "APP_ENV=production\nAPP_DEBUG=false\nBACKUP_PATH=/.env.bak\n", "text/plain; charset=utf-8"
	case "/wp-config.php.bak":
		if pr.style != "wordpress" {
			return "", false
		}
	case "/.env.bak", "/.env.backup":
		// Default recovery page.
	case "/backup.sql":
		body = sqlPage
	case "/backup.zip":
		body = zipPage
	default:
		return "", false
	}
	if s != nil && method == "GET" && route != "/.env" {
		s.LogHoneytoken("web-backup:"+route, "GET "+route)
	}
	h := map[string]string{"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'"}
	switch pr.style {
	case "wordpress":
		for k, v := range pr.wpHeaders() {
			h[k] = v
		}
		return apacheResponse(200, "OK", ct, body, h), true
	case "tomcat":
		return tomcatResponse(200, "", ct, body, h), true
	default:
		h["Server"] = "nginx/" + pr.persona.NginxVer
		return nginxResponse(200, "OK", ct, body, h), true
	}
}
