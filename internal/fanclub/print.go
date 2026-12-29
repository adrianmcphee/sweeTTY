package fanclub

import (
	_ "embed"
	"fmt"
	"strings"
	"unicode/utf8"

	"sweetty/internal/term"
)

// The thumbnail is line art. The printable poster and members' scans
// are fixed text renditions of the blue shades and frosted tips photos.
// No image decoder or visitor-supplied filename is involved at the prompt.
var (
	//go:embed art/locker.txt
	locker string
	//go:embed art/shades.txt
	shades string
	//go:embed art/pinup.txt
	pinup string
	//go:embed art/scan.txt
	scan string
	//go:embed art/small.txt
	smallScan string
)

// Poster is also the plain terminal fallback for the shell photo viewers.
func Poster(columns int) string {
	switch {
	case columns >= 67:
		return pinup
	case columns >= 30:
		return shades
	default:
		return "   (oOOo)\n   [o][o]\n    \\__/ *\n    /JT\\\n"
	}
}

type screen struct {
	Console
	term.Screen
}

func (c screen) width() int { return max(16, c.Columns-1) }

func (c screen) text(s string) string {
	if c.Color {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '•' {
			return '*'
		}
		if r > 126 {
			return '?'
		}
		return r
	}, s)
}

func (c screen) line(style, s string) {
	if c.Color && style != "" {
		s = style + s + normal
	}
	c.Console.Writeln(s)
}

func (c screen) Writeln(s string) { c.wrap("", "", s) }

// Keep each row short enough for the final column to remain unused. Count
// UTF-8 bytes conservatively so even wide characters stay within the screen.
func (c screen) wrap(style, indent, text string) {
	limit := c.width() - len(indent)
	for _, line := range strings.Split(c.text(text), "\n") {
		for len(line) > limit {
			i := strings.LastIndexByte(line[:limit+1], ' ')
			if i <= 2 {
				i = limit
				for !utf8.RuneStart(line[i]) {
					i--
				}
			}
			c.line(style, indent+line[:i])
			line = strings.TrimLeft(line[i:], " ")
		}
		c.line(style, indent+line)
	}
}

func shorten(title string, limit int) string {
	if len(title) <= limit {
		return title
	}
	n := limit - 3
	for !utf8.RuneStart(title[n]) {
		n--
	}
	return title[:n] + "..."
}

func (c screen) art(s string) {
	for row := range strings.SplitSeq(strings.TrimSuffix(s, "\n"), "\n") {
		c.line("", row)
	}
}

// Short subjects keep the joke readable beside the drawing. Opening a
// thread always shows its full subject, including visitor-written titles.
var shortSubjects = map[string]string{
	"j14":      "did ne1 else buy the Oct. J-14 TWICE??",
	"trade":    "WANTED July '98 Teen Machine poster!!",
	"starlake": "Star Lake July 11... ne pix of our sign??",
	"encore":   "who saw Justin give that girl his towel??",
	"line":     "floor or side?? plzzz answer b4 10!!",
	"tapes":    "Disney special tape tree (round 3)",
	"bus":      "got my pix back. 23 of the same hand.",
	"letter":   "Justin's b-day book *mind the holes*",
	"canada":   "Toronto peeps!! meet @ the t-shirt stand?",
	"wall":     "how do u get tape off & leave the paint??",
	"photos":   "NEW SCANS!! Justin after soundcheck",
	"first":    "~*~ Just-Inn Guestbook ~*~ check in here!!",
}

func (c screen) index(list []thread) {
	const heading = "The Just-Inn --- Justin Timberlake Fan Club --- 11/20/99"
	if c.Columns >= 70 {
		c.line(blue, "  .--- "+heading+" ---.")
		c.line("", "  |  Inn Keeper: LindsJT   *   Wake up calls are ON HOLD!!        |")
		c.line(blue, "  '---------------------------------------------------------------'")
	} else {
		c.wrap(blue, "", "The Just-Inn * 11/20/99")
		c.Writeln("Justin Timberlake Fan Club")
		c.Writeln("Inn Keeper: LindsJT")
	}
	// On an 80x24 screen the portrait and all 17 original topics fit
	// together with the menu and prompt. Small terminals stack them.
	portrait := strings.Split(strings.TrimSuffix(shades, "\n"), "\n")
	side := c.Columns >= 74
	if !side {
		c.art(Poster(min(c.Columns, 32)))
	}
	for i, a := range list {
		title := c.text(a.Title)
		limit := c.width() - 6
		var suffix string
		if side && i < len(portrait) {
			limit -= 30
			if short := shortSubjects[a.ID]; len(title) > limit && short != "" {
				title = short
			}
			title = shorten(title, limit)
			suffix = strings.Repeat(" ", limit-len(title)+2) + portrait[i]
			if c.Color {
				suffix = pink + suffix + normal
			}
		}
		number := fmt.Sprintf("%2d", i+1)
		if c.Color {
			number = blue + number + normal
		}
		c.line("", "  "+number+"  "+shorten(title, limit)+suffix)
	}
}

func (c screen) poster(posts []contribution) {
	c.wrap(pink, "", "~*~ JUSTIN TIMBERLAKE * locker size ~*~")
	// Only a single alphabetic initial can enter the fixed-width drawing.
	mark := "JT + _"
	if len(posts) > 0 {
		name := strings.ToUpper(posts[len(posts)-1].Msg.Name)
		if i := strings.IndexAny(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"); i >= 0 {
			mark = "JT + " + name[i:i+1]
		}
	}
	if c.Columns >= 65 {
		art := strings.Replace(locker, "JT + _", mark, 1)
		if mark != "JT + _" {
			art = strings.Replace(art, "(write ur initial here)", "(i used permanent ink!)", 1)
		}
		c.art(art)
	} else {
		c.art(Poster(c.Columns))
		c.Writeln("        <3 " + mark)
	}
	c.Writeln("LindsJT> set ur font to Courier b4 u print him!!")
	c.Writeln("JessDialUp> omg hes printing in the school library")
	c.Writeln("JessDialUp> HOW DO U CANCEL 131 COPIES")
}

func (c screen) photo(colorPhoto func() string) {
	switch {
	case c.Screen.Photo():
		c.art(colorPhoto())
	case c.Columns >= 67:
		c.art(scan)
	case c.Columns >= 31:
		c.art(smallScan)
	default:
		c.Writeln("  @O(oO)@\n  ( ^ ^ )\n   \\_v_/ *")
	}
	c.Writeln("LindsJT> took 45 mins to upload!! Mom says i need to get off NOW")
}
