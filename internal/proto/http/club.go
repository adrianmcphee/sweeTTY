package http

import (
	"sweetty/internal/fanclub"
	"sweetty/internal/server"
)

// Only the status lines emitted by these decoys. The protocol package
// stays independent of the standard HTTP client and server.
var clubStatus = map[int]string{
	200: "OK", 303: "See Other", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
	405: "Method Not Allowed", 409: "Conflict", 413: "Content Too Large",
	415: "Unsupported Media Type", 429: "Too Many Requests", 500: "Internal Server Error",
}

func (pr *Protocol) boardResponse(r fanclub.Response) string {
	h := map[string]string{
		"Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
		"Content-Security-Policy": "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
	}
	if r.Cookie != "" {
		h["Set-Cookie"] = r.Cookie
	}
	if r.Location != "" {
		h["Location"] = r.Location
	}
	if r.Type == "image/jpeg" {
		h["Cache-Control"] = "private, max-age=900"
	}
	reason := clubStatus[r.Code]
	switch pr.style {
	case "wordpress":
		for k, v := range pr.wpHeaders() {
			h[k] = v
		}
		return apacheResponse(r.Code, reason, r.Type, r.Body, h)
	case "tomcat":
		return tomcatResponse(r.Code, "", r.Type, r.Body, h)
	default:
		h["Server"] = "nginx/" + pr.persona.NginxVer
		return nginxResponse(r.Code, reason, r.Type, r.Body, h)
	}
}

func (pr *Protocol) apiStyle() bool { return pr.style == "ollama" || pr.style == "elasticsearch" }

// These optional listeners are fixed transcripts. Neither request bodies
// nor query parameters participate in the reply. No model or index exists.
func (pr *Protocol) apiResponse(s *server.Session, method, path string) string {
	status, ct, body := 404, "application/json", `{"error":"not found"}`
	extra := map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
	read := method == "GET" || method == "HEAD"
	reveal := ""
	if pr.style == "ollama" {
		switch {
		case read && path == "/":
			status, ct, body = 200, "text/plain; charset=utf-8", "Ollama is running"
		case read && path == "/api/version":
			status, body = 200, `{"version":"0.6.8"}`
		case read && path == "/api/tags":
			status, body = 200, `{"models":[{"name":"archive:1999","model":"archive:1999","size":1999000000}]}`
		case method == "POST" && path == "/api/chat":
			status, body = 200, `{"model":"archive:1999","message":{"role":"assistant","content":"Lindsey is away. Recording Justin on TRL. Please leave a message on the board at /forum/ on the main website."},"done":true}`
			reveal = "ollama"
		case method == "POST" && path == "/api/generate":
			status, body = 200, `{"model":"archive:1999","response":"Your request is number 2. Justin Timberlake is number 1 for the 63rd day in a row.","done":true}`
			reveal = "ollama"
		}
	} else {
		extra["X-Elastic-Product"] = "Elasticsearch"
		switch {
		case read && path == "/":
			status, body = 200, `{"name":"archive-01","cluster_name":"archive","version":{"number":"8.17.1"},"tagline":"You Know, for Search"}`
		case read && path == "/_cluster/health":
			status, body = 200, `{"cluster_name":"archive","status":"green","number_of_nodes":1,"active_primary_shards":1,"active_shards":1}`
		case read && path == "/_cat/indices":
			status, ct, body = 200, "text/plain; charset=utf-8", "green open fanclub-1999 1 0 1 0 1.4mb 1.4mb\n"
		case (read || method == "POST") && (path == "/_search" || path == "/fanclub-1999/_search"):
			status, body = 200, `{"took":56,"timed_out":false,"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_index":"fanclub-1999","_id":"1","_source":{"file":"justin.jpg","size":"1.44 MB","status":"Insert disk 2 for the rest of his hair."}}]}}`
			reveal = "elasticsearch"
		}
	}
	if s != nil && method != "HEAD" && reveal != "" {
		s.LogHoneytoken("web-api:"+reveal, "Justin archive")
	}
	return apacheResponse(status, clubStatus[status], ct, body, extra)
}
