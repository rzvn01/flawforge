package store

import (
	"syscall"
	"time"
)

const tcpUserTimeout = 18 // TCP_USER_TIMEOUT, not in package syscall for every architecture

// giveUp ends a connection when the other side has not confirmed what was sent for some time. The system alone would try
// for about 15 minutes after a database server is gone without a word.
func giveUp(c syscall.RawConn, after time.Duration) error {
	var failed error
	if err := c.Control(func(fd uintptr) {
		failed = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, int(after.Milliseconds()))
	}); err != nil {
		return err
	}
	return failed
}
