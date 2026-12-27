package http

import (
	"sweetty/internal/server"
	"sweetty/internal/shell/loot"
)

// Keep the backup small and self-contained. No request data enters the HTML.
var backupPage = `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Backup restored</title>
<style>body{background:#17142a;color:#fff4d6;text-align:center;font:16px system-ui;margin:6vh auto}img{max-width:85vw;max-height:52vh;border:5px solid white;transform:rotate(-3deg)}p{color:#ffd05c}</style>
<h1>Backup restored.</h1><p>0 passwords. 1 backup singer.</p>
<img alt="Justin Timberlake" src="` + loot.PortraitURI() + `">
<h2>Two-factor authentication</h2>Something you know. Someone you had on your wall.</html>`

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
	case "/.env.bak", "/.env.backup", "/backup.sql", "/backup.zip":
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
