package fanclub

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"sweetty/internal/event"
	"sweetty/internal/term"
)

// Terminal belongs to one interactive backup shell. Reconnecting to the
// line in that shell retains the guest's thread. No shared or on-disk mail.
type Terminal struct {
	// OnStep reports a milestone once per line, including across redials.
	OnStep func(string)
	r      reader
	topic  string
}

type Console interface {
	Screen() term.Screen
	Prompt(string) (string, bool)
	Writeln(string)
	LogBoard(*event.BoardAction)
}

const (
	pink   = "\x1b[1;35m"
	blue   = "\x1b[1;36m"
	normal = "\x1b[0m"
)

func (t *Terminal) display(c screen, list []thread) {
	if t.topic == "" {
		c.index(list)
		return
	}
	for _, a := range list {
		if a.ID != t.topic {
			continue
		}
		c.wrap(blue, "  ", ">> "+a.Room)
		c.wrap("", "  ", a.Title)
		for _, m := range a.Messages {
			c.wrap(pink, "  ", "* "+m.Name+"  "+m.Date)
			c.wrap("", "  ", m.Text)
			if m.Sig != "" {
				c.Writeln("    " + m.Sig)
			}
		}
		return
	}
}

func (t *Terminal) compose(c screen, newTopic bool) (url.Values, bool) {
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

func fortune(c screen, reveal func(string)) {
	c.wrap(pink, "", "  Megz99's fortune teller  *  Which guy will u marry??")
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
	c.wrap(pink, "", "  JUSTIN TIMBERLAKE!!!")
	c.Writeln("  if u got him too plz tell me what day!!")
	reveal("fortune")
}

// Run stays in line mode. The transport controls timeouts and recording.
// Only a successful post or ballot becomes a visitor action.
func (t *Terminal) Run(console Console, reveal func(string), colorPhoto func() string) {
	t.topic = ""
	show := true
	for {
		c := screen{console, console.Screen()}
		now := time.Now()
		list := topicsAt(t.r, now)
		if show {
			t.display(c, list)
			if t.r.checkBack(t.topic, now) && t.OnStep != nil {
				t.OnStep("return")
			}
		}
		if note := t.r.nextMail(now, ""); note != nil {
			c.wrap(pink, "", "  U got [M]ail!! "+note.From+" wrote back in "+note.Subject)
		}
		show = false
		menu := "  # Read  [G]uestbook  [N]ew  [V]ote  [A]rt  [B]oard  [Q]uit"
		if t.topic != "" {
			menu = "  [R]eply  [Enter] Reload  [B]oard  [G]uestbook  [A]rt  [Q]uit"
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
		c.wrap(blue, "", menu)
		line, ok := c.Prompt("Just-Inn > ")
		if !ok {
			return
		}
		c = screen{console, console.Screen()}
		var form url.Values
		cmd := strings.ToLower(strings.TrimSpace(line))
		switch cmd {
		case "q", "quit", "exit":
			return
		case "a":
			c.poster(t.r.Posts)
		case "b":
			t.topic = ""
			show = true
		case "":
			show = true
		case "m":
			if note := t.r.nextMail(time.Now(), ""); note != nil {
				t.topic = note.Topic
				show = true
			} else {
				c.Writeln("No new mail. Mom, get OFF the phone!!")
			}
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
			c.wrap(pink, "", "  ~*~ THE JUST-INN   /   ROOM 131   /   "+t.r.Posts[len(t.r.Posts)-1].Msg.Name+" ~*~")
			c.Writeln("  Admits one to the line for wristbands for the backstage drawing.")
			c.Writeln("  VOID IF LAMINATED. Plz print, cut out & laminate!!")
		case "p":
			if len(t.r.Posts) < 3 {
				c.Writeln("Members only!!")
				continue
			}
			reveal("photo")
			c.photo(colorPhoto)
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
		if res.Step != "" && t.OnStep != nil {
			t.OnStep(res.Step)
		}
		c.LogBoard(res.Action)
		if res.Action.Kind == "Vote" {
			c.Writeln("Vote saved!! " + t.r.Vote)
			continue
		}
		t.topic = t.r.Posts[len(t.r.Posts)-1].Topic
		c.Writeln("Msg saved!! Hit ENTER in a min to check 4 replies.")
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
