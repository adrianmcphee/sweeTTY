package term

import (
	"strings"
	"sync/atomic"
)

// Display belongs to one channel. SSH window-change requests run alongside
// the shell. Only the width can change after the PTY has been accepted.
type Display struct {
	columns atomic.Uint32
	color   bool
}

// Screen is a snapshot for a single response. Unknown clients get plain text.
type Screen struct {
	Columns int
	Color   bool
}

func (d *Display) Resize(columns uint32) {
	if columns != 0 {
		d.columns.Store(min(columns, 120))
	}
}

// SetType keeps no client-supplied strings. Only known colour terminals get
// the 256-colour half-block photos.
func (d *Display) SetType(name string) {
	d.color = false
	if len(name) > 64 {
		return
	}
	switch strings.ToLower(name) {
	case "xterm-256color", "screen-256color", "screen-256color-bce", "tmux-256color", "rxvt-unicode-256color", "xterm-kitty", "alacritty", "wezterm", "xterm-direct", "foot", "foot-extra":
		d.color = true
	}
}

func (d *Display) Screen() Screen {
	s := Screen{Columns: 80}
	if d != nil {
		if n := d.columns.Load(); n != 0 {
			s.Columns = int(n)
		}
		s.Color = d.color
	}
	return s
}

// Photo fits the 72-cell colour scans with a spare column for autowrap.
func (s Screen) Photo() bool { return s.Color && s.Columns >= 73 }
