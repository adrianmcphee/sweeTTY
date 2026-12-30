package fanclub

import (
	"strings"
	"time"
	"unicode"
)

const replyDelay = 45 * time.Second

// One reply per thread. If the visitor adds a quick correction before the
// regular arrives, answer the corrected message. Later posts cannot rewrite it.
func (r reader) answeredPost(topic string, now time.Time) int {
	selected := -1
	for i, p := range r.Posts {
		if p.Topic != topic {
			continue
		}
		if selected >= 0 && !p.Posted.Before(r.Posts[selected].Posted.Add(replyDelay)) {
			break
		}
		selected = i
	}
	if selected >= 0 && !now.Before(r.Posts[selected].Posted.Add(replyDelay)) {
		return selected
	}
	return -1
}

// Count the visitor's first actual read of a thread with a follow-up.
// Looking at the index or leaving the page open never generates a return.
func (r *reader) checkBack(topic string, now time.Time) bool {
	if topic == "" || r.checked || r.answeredPost(topic, now) < 0 {
		return false
	}
	r.checked = true
	return true
}

// Match words, not substrings. Never substitute guest text into a member's
// message or send it to a model. Unknown subjects retain the thread's reply.
func replyTo(p contribution) message {
	words := " " + strings.Join(strings.FieldsFunc(strings.ToLower(p.Msg.Text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }), " ") + " "
	has := func(keys ...string) bool {
		for _, k := range keys {
			if strings.Contains(words, " "+k+" ") {
				return true
			}
		}
		return false
	}
	switch {
	case has("taxes", "tax return", "tax tape"):
		return m(0, "20", "found dad's taxes!! they were in the box marked JUSTIN DO NOT TOUCH. so basically the safest place in the house.")
	case has("taped over", "tape over", "recorded over", "missed the end", "last 10 mins", "last ten minutes", "vcr", "vhs", "rerun", "dub") || has("repeat") && has("tv", "special", "tape", "trl", "mins"):
		return m(0, "20", "i have the last 10 mins!! mine says TAXES 97 so my dad wont tape over Justin again. plz dont ask where i put taxes 97.")
	case has("printer", "printout", "printing", "toner"):
		return m(0, "20", "shhh if u hit print again it remembers BOTH times. the school librarian just handed me 2 Justins face down like report cards :(")
	case has("poster", "posters", "centrefold", "centerfold", "pinup", "pin up"):
		return m(21, "20", "dont pull it out!! bend the staples back w/ a nail file. i tore mine rite thru Justin's eyebrow & now he looks worried.")
	case has("tickets", "ticket", "seats", "front row"):
		return m(17, "20", "our tix said PARTIAL VIEW. i saw ALL of Justin. my mom says thats not what they mean.")
	case has("blue shades", "sunglasses", "blue glasses"):
		return m(3, "20", "i bought the blue ones at the mall!! Justin looks sooo good in em. i look like im at the dentist.")
	case has("phone line", "dial up", "modem", "aol", "busy signal"):
		return m(9, "20", "i was at 98% of Justin when mom picked up. all i got was his forehead. its my wallpaper now.")
	}
	return regularReply(p.Topic, p.Room)
}
