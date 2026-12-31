//go:build !race

package testrace

// On tells whether the race detector watches: things take longer then. To leave cases out, use Some.
const On = false
