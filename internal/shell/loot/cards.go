package loot

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"strings"
)

//go:embed card.css
var CardCSS string

// An edition has one step in the four-card set. Alternate filenames can
// change the joke without increasing the number of steps a source has seen.
type Card struct {
	Back                                    bool
	Step                                    int
	Name, Question, Answer, Caption, Status string
	Alt, File, Next, Link                   string
	Paths                                   []string
	HTML, Plain, InvitedHTML                string
}

var cards = []Card{
	{Step: 1, Name: "Root", Question: "Who’s got root?", Answer: "It’s gonna be MAAIIII.", Caption: "56K HEARTTHROB", Status: "30 APR 2000 · 23:59:59",
		Alt: "Justin in tiny blue sunglasses", File: "jt3.jpg", Next: "/backup.sql", Link: "View highlights",
		Paths: []string{"/.env.bak", "/.env.backup", "/.env.production.bak", "/backup/.env"}},
	{Step: 2, Name: "Highlights", Question: "SELECT highlights FROM justin;", Answer: "Every. Single. Tip.", Caption: "TRL · CLASS OF ’99", Status: "1,999 ROWS RETURNED",
		Alt: "Justin with bleached tips in a yellow vest", File: "jt4.jpg", Next: "/backup.zip", Link: "Download uncompressed",
		Paths: []string{"/backup.sql", "/database.sql", "/db.sql", "/dump.sql", "/backup/db.sql"}},
	{Step: 3, Name: "Volume", Question: "Extract Justin’s curls?", Answer: "Insufficient volume.", Caption: "FROSTED · 99%", Status: "INSERT DISK 2 OF 1,999",
		Alt: "A close-up of Justin’s frosted curls", File: "jt6.jpg", Next: "/remote.bak", Link: "Request remote control",
		Paths: []string{"/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip", "/backup.tgz"}},
	{Step: 4, Name: "Control", Question: "Remote control granted.", Answer: "You’re the little one.", Caption: "JUSTIN HAS THE STRINGS", Status: "SESSION OWNER · JUSTIN",
		Alt: "Justin holding the strings of a miniature Justin puppet", File: "jt5.jpg", Next: "/.env.save", Link: "Flip tape",
		Paths: []string{"/remote.bak"}},
	{Back: true, Step: 1, Name: "Curl", Question: "You requested one curl.", Answer: "Justin sent the whole head.", Caption: "AIM · AWAY", Status: "56K · MODEM BUSY",
		Alt: "Justin’s frosted curls", File: "jt6.jpg", Next: "/backup.sql.gz", Link: "Check the roots",
		Paths: []string{"/.env.save", "/.env.orig", "/.env.local.bak", "/backup/.env.bak"}},
	{Back: true, Step: 2, Name: "Blond", Question: "SELECT natural_blond FROM justin;", Answer: "FALSE.", Caption: "FROSTED SINCE ’99", Status: "SOURCE · HIS ROOTS",
		Alt: "Justin with frosted tips and blue sunglasses", File: "jt3.jpg", Next: "/photos.zip", Link: "Load next pic",
		Paths: []string{"/backup.sql.gz", "/db.sql.gz", "/database.sql.gz", "/dump.sql.gz"}},
	{Back: true, Step: 3, Name: "Dial-up", Question: "Downloading Justin at 56K.", Answer: "Six minutes in. Still on his hair.", Caption: "JUSTIN_1999.JPG", Status: "MOM, HANG UP!",
		Alt: "A close-up of Justin’s frosted curls", File: "jt6.jpg", Next: "/.env.old", Link: "Retry",
		Paths: []string{"/site.tar.gz", "/www.tar.gz", "/images.zip", "/photos.zip", "/public_html.zip"}},
	{Back: true, Step: 4, Name: "Tips", Question: "Root access denied.", Answer: "Justin only shares the tips.", Caption: "NO ROOTS SHOWING", Status: "LAST SEEN · 1998",
		Alt: "Justin with bleached tips in a yellow vest", File: "jt4.jpg", Next: "/.env.bak", Link: "Rewind",
		Paths: []string{"/.env.old", "/.env~", "/wp-config.php.bak", "/wp-config.php.old"}},
}

var photos = map[string][]byte{}
var byPath = map[string]*Card{}

// Handwritten labels on one family VHS. The address only exists on an
// admitted reader's copy. Previews and early reads use the ordinary label.
var tape = [2][4]string{
	{"TAXES '97. DO NOT ERASE.", "why is Justin on dad's tax tape??", "last 10 mins missing. WHO HIT RECORD", "wait!! there's a 2nd copy..."},
	{"found it under the VCR instructions", "it says TAXES '97 in MY handwriting", "hold on, gotta rewind past the weather", "ok so where did i put the actual taxes??"},
}

func (c Card) label() string {
	side := 0
	if c.Back {
		side = 1
	}
	return tape[side][c.Step-1]
}

func init() {
	for i := range cards {
		c := &cards[i]
		if photos[c.File] == nil {
			photos[c.File] = webPhoto(c.File)
		}
		src := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(photos[c.File])
		c.HTML = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Justin Timberlake • " + c.Answer + "</title>" +
			"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><style>body{margin:0}body .jtstage{min-height:100svh}" + CardCSS + "</style>" + c.face(src, true)
		c.InvitedHTML = strings.Replace(c.HTML, `<a class="jtnext"`, `<div class="jtnote">i saved the last 10 mins!!<br><a href="/guestbook">~* Linds *~</a></div><a class="jtnext"`, 1)
		c.Plain = fmt.Sprintf("JT FAN CLUB   /   CARD %02d OF 04\nJustin Timberlake   *   %s\n\n%s\n%s\n\n%s\n", c.Step, c.Caption, c.Question, c.Answer, c.Status)
		if c.Next != "" {
			c.Plain += c.label() + "\n"
			c.Plain += c.Link + "  ::  " + c.Next + "\n"
		}
		for _, path := range c.Paths {
			byPath[path] = c
		}
	}
}

func Lookup(path string) *Card { return byPath[path] }

// Photo resolves an exact catalog key. It never uses a request as a filename.
func Photo(key string) []byte { return photos[key] }

// Only compiled-in literals reach the markup. In the console the link is
// a label, so opening a preview or a replay can never hit a decoy.
func (c Card) face(src string, live bool) string {
	next := ""
	if c.Next != "" {
		next = `<span class="jtnext">` + c.Link + ` &rsaquo;</span>`
		if live {
			next = `<a class="jtnext" href="` + c.Next + `">` + c.Link + ` &rsaquo;</a>`
		}
	}
	return fmt.Sprintf(`<div class="jtstage jt%d"><article class="jtcard">
<header><b>Justin Timberlake</b><span>★ %02d / 04</span></header>
<p>%s</p><figure><img alt="%s" src="%s"><figcaption>%s</figcaption></figure>
<h1>%s</h1><div class="jtlabel">%s</div>%s<footer><span>JT FAN CLUB</span><span>%s</span></footer>
</article></div>`, c.Step, c.Step, c.Question, c.Alt, src, c.Caption, c.Answer, c.label(), next, c.Status)
}

// Previews are dormant HTML templates. Match a recorded response by its
// complete body digest. Never parse markup or image URLs from a recording.
func Previews() string {
	var out strings.Builder
	for _, c := range cards {
		fmt.Fprintf(&out, `<template class="jtprint" data-name="%s" data-step="%d" data-paths="%s" data-digest="%x" data-invited="%x">%s</template>`,
			c.Name, c.Step, strings.Join(c.Paths, " "), sha256.Sum256([]byte(c.HTML)), sha256.Sum256([]byte(c.InvitedHTML)), c.face("/dashboard/jt-cards/"+c.File, false))
	}
	return out.String()
}
