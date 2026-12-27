//go:build linux && (amd64 || arm64)

package main

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLockdownResult(t *testing.T) {
	if err := lockdownResult(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := lockdownResult(1234, 0); err == nil {
		t.Fatal("a thread failed to synchronize but startup continued")
	}
	if err := lockdownResult(^uintptr(0), unix.EPERM); !errors.Is(err, unix.EPERM) {
		t.Fatalf("lost kernel error: %v", err)
	}
}
