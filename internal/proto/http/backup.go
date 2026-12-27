package http

import (
	"strings"

	"sweetty/internal/server"
	"sweetty/internal/shell/loot"
)

// Ordinary page visits, health checks and HEAD probes stay quiet.
func (pr *Protocol) backup(s *server.Session, method, route string, plain bool) (string, bool) {
	if method != "GET" && method != "HEAD" {
		return "", false
	}
	body, ct := "APP_ENV=production\nAPP_DEBUG=false\nBACKUP_PATH=/.env.bak\n", "text/plain; charset=utf-8"
	if route != "/.env" {
		card := loot.Lookup(route)
		if card == nil || (strings.HasPrefix(route, "/wp-config.") && pr.style != "wordpress") {
			return "", false
		}
		if plain {
			body = card.Plain
		} else {
			body, ct = card.HTML, "text/html; charset=utf-8"
		}
	}
	if s != nil && method == "GET" && route != "/.env" {
		s.LogHoneytoken("web-backup:"+route, "GET "+route)
	}
	h := map[string]string{"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", "Referrer-Policy": "no-referrer"}
	h["Vary"] = "Accept, User-Agent"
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
