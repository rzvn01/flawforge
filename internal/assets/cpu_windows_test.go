package assets

import (
	"syscall"
	"time"
)

// cpuTime is what this process has worked so far. Unlike the clock, it does not run while others have the processor.
func cpuTime() time.Duration {
	var created, ended, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(syscall.Handle(^uintptr(0)), &created, &ended, &kernel, &user); err != nil {
		panic(err)
	}
	ticks := func(t syscall.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) } // of 100 ns
	return time.Duration(ticks(kernel)+ticks(user)) * 100
}
