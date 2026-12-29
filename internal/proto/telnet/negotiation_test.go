package telnet_test

// The server requests terminal type and window size. A client can accept
// either option independently. Repeating the option request in response
// to an acknowledgement can cause a negotiation loop.

import (
	"strings"
	"testing"
	"time"
)

func TestTelnetRefusesOfferedOption(t *testing.T) {
	h, _ := setup(t, "ubuntu")
	if _, ok := h.ReadUntil("login:", 2*time.Second); !ok {
		t.Fatal("never saw login prompt")
	}
	// IAC DO LINEMODE (0x22): an option the server neither drives nor offered, so it
	// must refuse rather than black-hole the request.
	h.SendBytes([]byte{0xff, 0xfd, 0x22})
	out := h.ReadFor(400 * time.Millisecond)
	if !strings.Contains(out, "\xff\xfc\x22") { // IAC WONT LINEMODE
		t.Fatalf("server did not refuse the offered option (negotiation black hole): % x", []byte(out))
	}
}

func TestTelnetDeclinesClientOption(t *testing.T) {
	h, _ := setup(t, "ubuntu")
	if _, ok := h.ReadUntil("login:", 2*time.Second); !ok {
		t.Fatal("never saw login prompt")
	}
	// IAC WILL STATUS (0x05): a client offer the server never solicited; it declines.
	h.SendBytes([]byte{0xff, 0xfb, 0x05})
	out := h.ReadFor(400 * time.Millisecond)
	if !strings.Contains(out, "\xff\xfe\x05") { // IAC DONT STATUS
		t.Fatalf("server did not decline the client option: % x", []byte(out))
	}
}

// A TTYPE SEND is a subnegotiation. Repeating DO or querying every
// duplicate WILL can loop with clients that echo our option requests.
func TestTelnetAsksOnceForType(t *testing.T) {
	h, _ := setup(t, "ubuntu")
	if _, ok := h.ReadUntil("login:", 2*time.Second); !ok {
		t.Fatal("missing login")
	}
	h.SendBytes([]byte{0xff, 0xfb, 0x18, 0xff, 0xfb, 0x18})
	if out := h.ReadFor(300 * time.Millisecond); !strings.HasSuffix(out, "\xff\xfa\x18\x01\xff\xf0") || strings.Count(out, "\xff") != 2 {
		t.Fatalf("expected one TTYPE SEND, got % x", out)
	}
}

// TestTelnetRefusesSGA proves the server refuses suppress-go-ahead (DO SGA -> WONT
// SGA). It stays in line mode on purpose: offering SGA without ECHO is what drops a
// BSD/macOS client into kludge line mode and echoes a stray ^M at the prompt.
func TestTelnetRefusesSGA(t *testing.T) {
	h, _ := setup(t, "ubuntu")
	if _, ok := h.ReadUntil("login:", 2*time.Second); !ok {
		t.Fatal("never saw login prompt")
	}
	h.SendBytes([]byte{0xff, 0xfd, 0x03}) // IAC DO SGA
	out := h.ReadFor(300 * time.Millisecond)
	if !strings.Contains(out, "\xff\xfc\x03") { // IAC WONT SGA
		t.Fatalf("server did not refuse SGA with WONT SGA; got % x", []byte(out))
	}
}

// TestTelnetDoesNotLoopOnNawsAck proves the server stays silent when the client
// acknowledges the NAWS it solicited (IAC WILL NAWS), rather than answering and
// risking an endless negotiation exchange.
func TestTelnetDoesNotLoopOnNawsAck(t *testing.T) {
	h, _ := setup(t, "ubuntu")
	if _, ok := h.ReadUntil("login:", 2*time.Second); !ok {
		t.Fatal("never saw login prompt")
	}
	h.SendBytes([]byte{0xff, 0xfb, 0x1f}) // IAC WILL NAWS
	out := h.ReadFor(300 * time.Millisecond)
	if strings.ContainsRune(out, 0xff) {
		t.Fatalf("server answered the NAWS acknowledgement; this can loop: % x", []byte(out))
	}
}

// TestUnterminatedSubnegotiationDoesNotHang is the hostile-input pin for the IAC
// reader: a client that opens a subnegotiation (IAC SB) and then streams bytes with
// no terminating IAC SE must not pin the reader on the socket. The scan is bounded,
// so an oversized subnegotiation ends the read and the session promptly instead of
// looping until the idle timeout.
func TestUnterminatedSubnegotiationDoesNotHang(t *testing.T) {
	h, _ := setup(t, "ubuntu")
	if _, ok := h.ReadUntil("login:", 2*time.Second); !ok {
		t.Fatal("never saw login prompt")
	}
	// IAC SB followed by a long run with no IAC SE - never terminates.
	junk := []byte{0xff, 0xfa} // IAC SB
	for range 1024 {
		junk = append(junk, 'A')
	}
	h.SendBytes(junk)
	if _, ok := h.WaitEvent("SESSION_END", 3*time.Second); !ok {
		t.Fatal("an unterminated subnegotiation did not end the session (the IAC reader hung)")
	}
}
