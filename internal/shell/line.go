package shell

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"sweetty/internal/fanclub"
)

// A line exists only in the interactive, nested backup shell. Nothing
// listens on the advertised port. Leaving that shell discards the board.
type archiveLine struct {
	started, firstRead        time.Time
	firstFile                 string
	firstCommand              int
	second, opened, continued bool
	port                      string
	board                     fanclub.Terminal
}

func (sh *Shell) noteImage(abs string) {
	l := sh.line
	if l == nil || l.port != "" || sh.capture != nil || sh.execDepth != 1 || !sh.isLootImage(abs) {
		return
	}
	if l.firstFile == "" {
		sh.s.LogRaw("BOARD_STEP", "first")
	} else if !l.continued && abs != l.firstFile && sh.s.CmdCount != l.firstCommand {
		l.continued = true
		sh.s.LogRaw("BOARD_STEP", "next")
	}
	l.note(abs, sh.s.CmdCount, time.Now())
}

func (l *archiveLine) note(abs string, command int, now time.Time) {
	if l.firstFile == "" {
		l.firstFile, l.firstRead, l.firstCommand = abs, now, command
	} else if command != l.firstCommand && abs != l.firstFile && now.Sub(l.firstRead) >= 20*time.Second {
		l.second = true
	}
}

const mailbox = "/var/mail/root"

// Deliver between prompts, never in the output of a file command. The
// message is fixed system text in the same disposable VFS as all other mail.
func (sh *Shell) deliverMail(now time.Time) {
	l := sh.line
	if l == nil || !l.second || l.port != "" || now.Sub(l.started) < fanclub.MinVisit || sh.p.GatewayIP == "" {
		return
	}
	if _, err := sh.fs.Stat(mailbox); err == nil {
		return
	}
	port := strconv.Itoa(49152 + rand.IntN(16384))
	note := fmt.Sprintf("From backup@%s %s\nTo: root\nSubject: cold restore / console moved\n\nTape catalog is on the other line until the index finishes.\n  telnet %s %s\nCheck the messages before requesting another mount.\n", sh.p.Hostname, now.Format(time.ANSIC), sh.p.GatewayIP, port)
	if sh.fs.WriteFile(mailbox, []byte(note)) != nil {
		return
	}
	l.port = port
	sh.s.LogRaw("BOARD_INVITE", "terminal")
	sh.s.Writeln("You have new mail in " + mailbox)
}

// Only a literal, standalone line at the nested prompt can enter this
// menu. Piped, captured and non-interactive commands never read more input.
func (sh *Shell) dial(line string) bool {
	l := sh.line
	if l == nil || l.port == "" || sh.s.Capturing() {
		return false
	}
	args := strings.Fields(line)
	if len(args) != 3 || args[0] != "telnet" || args[1] != sh.p.GatewayIP || args[2] != l.port {
		return false
	}
	sh.last = 0
	sh.s.Writeln("Trying " + sh.p.GatewayIP + "...")
	sh.s.Writeln("Connected to " + sh.p.GatewayIP + ".")
	sh.s.Writeln("Escape character is '^]'.")
	sh.s.Writeln("")
	sh.s.Writeln("  Archive services    [1] Catalog   [2] Restore   [M] Messages   [Q] Quit")
	mount := 0
	for {
		answer, ok := sh.s.Prompt("Selection > ")
		if !ok {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "1":
			sh.s.Writeln("  VOL 01   online      VOL 02   see operator messages")
			continue
		case "2":
			switch mount {
			case 0:
				sh.s.Writeln("Insert volume 2 in drive A: and retry.")
			case 1:
				sh.s.Writeln("Volume 2 detected. Please insert the last volume first.")
			default:
				sh.s.Writeln("Last volume unknown. See operator messages.")
			}
			mount = (mount + 1) % 3
			continue
		case "m":
			if !l.opened {
				sh.s.LogRaw("BOARD_OPEN", "terminal")
				l.opened = true
			}
			l.board.OnStep = func(step string) { sh.s.LogRaw("BOARD_STEP", step) }
			l.board.Run(sh.s, func(kind string) {
				sh.s.LogHoneytoken("terminal-club:"+kind, "The Just-Inn")
			}, randomReveal)
		case "q", "quit", "exit":
		default:
			sh.s.Writeln("Select 1, 2, M or Q.")
			continue
		}
		sh.s.Writeln("Connection closed by foreign host.")
		return true
	}
}
