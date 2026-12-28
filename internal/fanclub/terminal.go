package fanclub

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"sweetty/internal/event"
)

// Terminal belongs to one interactive backup shell. Reconnecting to the
// line in that shell retains the guest's thread. No shared or on-disk mail.
type Terminal struct {
	r     reader
	topic string
}

type Console interface {
	Prompt(string) (string, bool)
	Writeln(string)
	LogBoard(*event.BoardAction)
}

const (
	pink   = "\x1b[1;35m"
	blue   = "\x1b[1;36m"
	normal = "\x1b[0m"
)

// All terminal escapes come from the program. Reader fields have already
// passed field() on entry. Wrap even an unbroken word on a narrow terminal.
func paragraph(c Console, s string) {
	for _, line := range strings.Split(s, "\n") {
		var buf strings.Builder
		for _, word := range strings.Fields(line) {
			if buf.Len() > 0 && buf.Len()+1+len(word) > 72 {
				c.Writeln("  " + buf.String())
				buf.Reset()
			}
			for len(word) > 72 {
				n := 72
				for !utf8.RuneStart(word[n]) {
					n--
				}
				c.Writeln("  " + word[:n])
				word = word[n:]
			}
			if buf.Len() > 0 {
				buf.WriteByte(' ')
			}
			buf.WriteString(word)
		}
		c.Writeln("  " + buf.String())
	}
}

func (t *Terminal) display(c Console, list []thread) {
	if t.topic == "" {
		c.Writeln(blue + "  .--- The Just-Inn --- Justin Timberlake Fan Club --- 11/20/99 --." + normal)
		c.Writeln("  |  Inn Keeper: LindsJT   *   Wake up calls are ON HOLD!!        |")
		c.Writeln("  '---------------------------------------------------------------'")
		for i, a := range list {
			title := a.Title
			if runes := []rune(title); len(runes) > 62 {
				title = string(runes[:59]) + "..."
			}
			c.Writeln(fmt.Sprintf("  %s%2d%s  %s", blue, i+1, normal, title))
		}
		return
	}
	for _, a := range list {
		if a.ID != t.topic {
			continue
		}
		c.Writeln(blue + "  >> " + a.Room + normal)
		paragraph(c, a.Title)
		for _, m := range a.Messages {
			c.Writeln(pink + "  * " + m.Name + normal + "  " + m.Date)
			paragraph(c, m.Text)
			if m.Sig != "" {
				c.Writeln("    " + m.Sig)
			}
		}
		return
	}
}

func (t *Terminal) compose(c Console, newTopic bool) (url.Values, bool) {
	form := url.Values{}
	if newTopic {
		for i, room := range rooms {
			c.Writeln(fmt.Sprintf("  %d  %s", i+1, room))
		}
		line, ok := c.Prompt("Room # > ")
		if !ok {
			return nil, false
		}
		n, _ := strconv.Atoi(strings.TrimSpace(line))
		if n < 1 || n > len(rooms) {
			c.Writeln("No such room.")
			return nil, true
		}
		form.Set("room", rooms[n-1])
		title, ok := c.Prompt("Subject > ")
		if !ok {
			return nil, false
		}
		form.Set("title", title)
	} else {
		form.Set("topic", t.topic)
	}
	name, ok := c.Prompt("Screen name > ")
	if !ok {
		return nil, false
	}
	c.Writeln("  480 chars max. No personal info plz!! Blank cancels.")
	msg, ok := c.Prompt("Message > ")
	if !ok || strings.TrimSpace(msg) == "" {
		return nil, ok
	}
	form.Set("name", name)
	form.Set("text", msg)
	return form, true
}

func fortune(c Console, reveal func(string)) {
	c.Writeln(pink + "  Megz99's fortune teller  *  Which guy will u marry??" + normal)
	color, ok := c.Prompt("[P]ink  [B]lue  [R]ed  [G]reen > ")
	if !ok {
		return
	}
	choices := flaps(map[string]string{"p": "Pink", "b": "Blue", "r": "Red", "g": "Green"}[strings.ToLower(strings.TrimSpace(color))])
	if choices == nil {
		c.Writeln("Thats not a color!!")
		return
	}
	n, ok := c.Prompt("Pick a flap (" + strings.Join(choices, " ") + ") > ")
	if !ok {
		return
	}
	n = strings.TrimSpace(n)
	if !slices.Contains(choices, n) {
		c.Writeln("No peeking!!")
		return
	}
	if n == "8" {
		c.Writeln("  JC   <<< who peeled the glue off??!!")
	}
	c.Writeln(pink + "  JUSTIN TIMBERLAKE!!!" + normal)
	c.Writeln("  if u got him too plz tell me what day!!")
	reveal("fortune")
}

// Run stays in line mode. The transport controls timeouts and recording.
// Only a successful post or ballot becomes a visitor action.
func (t *Terminal) Run(c Console, reveal func(string)) {
	t.topic = ""
	show := true
	for {
		list := topics(t.r)
		if show {
			t.display(c, list)
		}
		show = false
		menu := "  # Read  [G]uestbook  [N]ew  [V]ote  [B]oard  [Q]uit"
		if t.topic != "" {
			menu = "  [R]eply  [Enter] Reload  [B]oard  [G]uestbook  [Q]uit"
		}
		if t.topic == "j14" {
			menu += "  [F]old"
		}
		if len(t.r.Posts) > 0 {
			menu += "  [K]ey"
		}
		if len(t.r.Posts) >= 3 {
			menu += "  [P]ic"
		}
		c.Writeln(blue + menu + normal)
		line, ok := c.Prompt("Just-Inn > ")
		if !ok {
			return
		}
		var form url.Values
		cmd := strings.ToLower(strings.TrimSpace(line))
		switch cmd {
		case "q", "quit", "exit":
			return
		case "b":
			t.topic = ""
			show = true
		case "":
			show = true
		case "g":
			t.topic = "first"
			show = true
		case "r", "n":
			if cmd == "r" && t.topic == "" {
				c.Writeln("Pick a msg first!!")
				continue
			}
			form, ok = t.compose(c, cmd == "n")
			if !ok {
				return
			}
		case "v":
			for i, opt := range choices {
				c.Writeln(fmt.Sprintf("  %d  %s", i+1, opt))
			}
			line, ok := c.Prompt("December pic # > ")
			if !ok {
				return
			}
			n, _ := strconv.Atoi(strings.TrimSpace(line))
			if n < 1 || n > len(choices) {
				c.Writeln("Pick a pic!!")
				continue
			}
			form = url.Values{"vote": {choices[n-1]}}
		case "f":
			if t.topic == "j14" {
				fortune(c, reveal)
			} else {
				c.Writeln("Huh?? Try B for the board.")
			}
		case "k":
			if len(t.r.Posts) == 0 {
				c.Writeln("Plz sign in at the guestbook!!")
				continue
			}
			c.Writeln(pink + "  ~*~ THE JUST-INN   /   ROOM 131   /   " + t.r.Posts[len(t.r.Posts)-1].Msg.Name + " ~*~" + normal)
			c.Writeln("  Admits one to the line for wristbands for the backstage drawing.")
			c.Writeln("  VOID IF LAMINATED. Plz print, cut out & laminate!!")
		case "p":
			if len(t.r.Posts) < 3 {
				c.Writeln("Members only!!")
				continue
			}
			reveal("photo")
		default:
			n, _ := strconv.Atoi(cmd)
			if n < 1 || n > len(list) {
				c.Writeln("Huh?? Try B for the board.")
				continue
			}
			t.topic = list[n-1].ID
			show = true
		}
		if form == nil {
			continue
		}
		res := t.r.submit(form, time.Now())
		if res.Action == nil {
			c.Writeln(res.Body)
			continue
		}
		c.LogBoard(res.Action)
		if res.Action.Kind == "Vote" {
			c.Writeln("Vote saved!! " + t.r.Vote)
			continue
		}
		t.topic = t.r.Posts[len(t.r.Posts)-1].Topic
		c.Writeln("Msg saved!! Hit ENTER to check 4 replies.")
		switch len(t.r.Posts) {
		case 1:
			c.Writeln("Ur room [K]ey is at the desk. 2 more msgs 4 my Justin pic!!")
		case 2:
			c.Writeln("One more msg 4 my Justin pic!!")
		case 3:
			c.Writeln("OMG the scan finished!! Hit [P] to see him!!")
		}
	}
}
