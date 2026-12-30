package http

import (
	"strings"

	"sweetty/internal/fanclub"
	"sweetty/internal/server"
	"sweetty/internal/shell/loot"
)

// Ordinary page visits, health checks and HEAD probes stay quiet.
func (pr *Protocol) backup(s *server.Session, method, route string, plain bool, visit fanclub.Visit) (string, bool) {
	if method != "GET" && method != "HEAD" {
		return "", false
	}
	body, ct := "APP_ENV=production\nAPP_DEBUG=false\nBACKUP_PATH=/.env.bak\n", "text/plain; charset=utf-8"
	visit.Head = method == "HEAD"
	var invite fanclub.Invitation
	if route == "/.env" {
		invite = pr.board.Visit(visit, 0, pr.clock())
	} else {
		card := loot.Lookup(route)
		if card == nil || (strings.HasPrefix(route, "/wp-config.") && pr.style != "wordpress") {
			return "", false
		}
		visit.Back = card.Back
		invite = pr.board.Visit(visit, card.Step, pr.clock())
		switch {
		case !invite.ShowCard:
			// A direct request names a sibling backup, never the current file.
			next := "/.env.bak"
			if card.Step == 1 {
				next = "/backup.sql"
			}
			body = "BACKUP_PATH=" + next + "\n"
			if !plain {
				body = `<!doctype html><title>Backup index</title><pre>Last snapshot   <a href="` + next + `">` + next + `</a></pre>`
				ct = "text/html; charset=utf-8"
			}
		case plain:
			body = card.Plain
			if invite.Allowed {
				body += "~* Linds *~  ::  /guestbook\n"
			}
		default:
			body, ct = card.HTML, "text/html; charset=utf-8"
			if invite.Allowed {
				body = card.InvitedHTML
			}
		}
		if s != nil && !visit.Head && invite.ShowCard {
			if invite.Step != "" {
				s.LogRaw("BOARD_STEP", invite.Step)
			}
			if invite.Reason != "" {
				s.LogRaw("BOARD_INVITE", invite.Reason)
			}
			s.LogHoneytoken("web-backup:"+route, "GET "+route)
		}
	}
	h := map[string]string{"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; img-src data:; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", "Referrer-Policy": "no-referrer"}
	h["Vary"] = "Accept, User-Agent, Cookie"
	if invite.Cookie != "" {
		h["Set-Cookie"] = invite.Cookie
	}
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
