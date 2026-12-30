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

// A reply belongs to a single immutable post. Its index is stable even
// when another topic moves to the top of the list. Only a read consumes it.
type mail struct{ Topic, Subject, From string }

func (r reader) nextMail(now time.Time, showing string) *mail {
	for i := len(r.Posts) - 1; i >= 0; i-- {
		p := r.Posts[i]
		if p.Topic == showing || r.seen[i] || r.answeredPost(p.Topic, now) != i {
			continue
		}
		return &mail{p.Topic, p.Title, replyTo(p).Name}
	}
	return nil
}

// Signal the first return once per reader, even across several threads.
func (r *reader) checkBack(topic string, now time.Time) bool {
	if topic == "" {
		return false
	}
	i := r.answeredPost(topic, now)
	if i < 0 || r.seen[i] {
		return false
	}
	r.seen[i] = true
	if r.checked {
		return false
	}
	r.checked = true
	return true
}

// Match words, not substrings. Never substitute guest text into a member's
// message or send it to a model. Unknown subjects retain the thread's reply.
func replyTo(p contribution) message {
	text := p.Msg.Text
	if strings.HasPrefix(p.Topic, "post") {
		text += " " + p.Title
	}
	words := " " + strings.Join(strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }), " ") + " "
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
	case has("trl", "carson", "countdown"):
		return m(6, "20", "i made a sign that said JUSTIN LOOK DOWN. he did!! at his shoe. my mom says that counts.")
	case has("disposable camera", "film", "negatives", "double prints"):
		return m(5, "20", "got doubles back from the drugstore!! 23 pics of the back of this girls head & 1 of Justin. she wants copies.")
	case has("frosted tips", "hair gel", "bleach", "sun in"):
		return m(12, "20", "my brother tried to do Justin's hair w/ Sun-In. he has to be in the christmas card like that.")
	case has("locker", "yearbook", "school photo"):
		return m(10, "20", "my locker jammed & the janitor opened it. he said hi Justin before he said hi to ME.")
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
