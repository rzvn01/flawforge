package app

import "github.com/rzvn01/flawforge/internal/winkb"

// windowsUpdates names the update that brings the version of a step, for each operating system on which the step is the
// Windows itself and its version a build: digits, or nothing when the list does not have the build. Then the update is
// not known. Nil without a list, and for every other step: a program can have a version that looks like a build.
func (w *World) windowsUpdates(u *updates, packages map[int32]bool, versions map[string]string) map[string]string {
	if w.WindowsUpdates == nil {
		return nil
	}
	system := false
	for p := range packages {
		system = system || u.systems[p]
	}
	if !system {
		return nil
	}
	var out map[string]string
	for family, version := range versions {
		if kb, windows := winkb.Update(w.WindowsUpdates, version); windows {
			if out == nil {
				out = map[string]string{}
			}
			out[family] = kb
		}
	}
	return out
}
