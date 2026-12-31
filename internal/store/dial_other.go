//go:build !linux

package store

import (
	"syscall"
	"time"
)

func giveUp(syscall.RawConn, time.Duration) error { return nil }
