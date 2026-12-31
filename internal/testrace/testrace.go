// Package testrace makes long tests shorter where the race detector watches them, because it makes them many times
// slower. The same tests run whole without it: .github/workflows/build.yml names them in SHORTER.
package testrace

import "time"

// Some returns the first few of the cases with the race detector, and all of them without it.
func Some[T any](few int, all ...T) []T {
	if On {
		return all[:min(few, len(all))]
	}
	return all
}

// Time is how long something may take in a test: several times as long with the race detector, which often runs on a small
// machine beside other tests.
func Time(usual time.Duration) time.Duration {
	if On {
		return 6 * usual
	}
	return usual
}
