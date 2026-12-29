package server

import (
	"net"
	"testing"
	"time"
)

// Simulate the deadline left on the socket by a prompt before a long
// pause. A PTY echo or keepalive is a direct write by the SSH mux.
func TestTransportWriteAfterIdle(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	c := &HandshakeTransport{Conn: raw}
	past := time.Now().Add(-time.Minute)
	raw.SetWriteDeadline(past)
	if _, err := c.Write([]byte("X")); err == nil {
		t.Fatal("handshake timeout bypassed")
	}
	c.Established(time.Now().Add(2 * time.Second))
	raw.SetWriteDeadline(past)
	result := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte("Y"))
		result <- err
	}()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	var got [1]byte
	if _, err := peer.Read(got[:]); err != nil || got[0] != 'Y' {
		t.Fatal("lost first PTY echo", err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	c.Established(past)
	if _, err := c.Write([]byte("Z")); err == nil {
		t.Fatal("session cap bypassed")
	}
}
