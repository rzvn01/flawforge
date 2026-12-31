#!/bin/bash
# Tests the update from earlier versions to this one, with databases that those versions make themselves.
#
#   tests/upgrade/run.sh [-w folder] [-p part] [-t commit] [version ...]
#
# It needs git with the history, Go and a PostgreSQL that is only for tests, as TEST_DATABASE_URL with the right to make
# databases. Never use a copy of a real database.
# The versions are commits; without any, those of versions.txt are taken. With -t the update goes to that commit and not to
# the state of this folder. The parts are the tests of this folder, such as -p 'TestUpdate$'; most take one to three
# minutes for a version, and without -p all of them run.
#
#   UPGRADE_PARALLEL=4         how many run at the same time
#   UPGRADE_CONFIRM_HOURS=720  another FIX_CONFIRM_HOURS than 24
#   UPGRADE_DAYS=7             how many reads there are between the update and the repairs, for TestRepairedAfterTheUpdate
#   UPGRADE_PACE=real          the rounds wait for minutes, as they do in an installation; then nothing can be repaired in them
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd); work=${TMPDIR:-/tmp}/flawforge-upgrade; part=. to=
while getopts w:p:t: o; do case $o in w) work=$OPTARG ;; p) part=$OPTARG ;; t) to=$OPTARG ;; *) exit 2 ;; esac; done; shift $((OPTIND - 1))
[ $# -gt 0 ] || set -- $(sed 's/#.*//' "$here/versions.txt")
: "${TEST_DATABASE_URL:?is the address of a PostgreSQL that is only for tests}"
mkdir -p "$work"
build() { # <name> <folder with the source>
  (cd "$2" && go build -o "$work/$1.new" ./cmd/flawforge) && mv "$work/$1.new" "$work/$1"
  # The same program with a clock that can be set, for tests of days. It does not wait for the first turn of its work.
  jobs=$(cd "$2" && pwd)/internal/server/jobs.go
  sed 's|time\.NewTimer(first)|time.NewTimer(first / 200)|; s|time\.NewTicker(s\.poll)|time.NewTicker(s.poll / 25)|' "$jobs" > "$work/$1-clock-jobs.go"
  [ "$(diff "$jobs" "$work/$1-clock-jobs.go" | grep -c '^>')" = 2 ] || { echo "the turns of the work of $1 are not where they were" >&2; exit 1; }
  clock=$(go env GOROOT)/src/time
  sed 's/^func Now() Time {/func unshifted() Time {/' "$clock/time.go" > "$work/$1-clock-time.go"
  cat > "$work/$1-clock-shift.go" <<'END'
package time

import "syscall"

var testShift = func() Duration {
	text, _ := syscall.Getenv("FLAWFORGE_TEST_SHIFT")
	n := Duration(0)
	for _, c := range []byte(text) {
		n = 10*n + Duration(c-'0')
	}
	return n * Second
}()

// Now is without the monotonic clock, so that all differences are those of the clock that was set.
func Now() Time {
	t := unshifted()
	t.stripMono()
	return t.Add(testShift)
}
END
  printf '{"Replace":{"%s":"%s","%s":"%s","%s":"%s"}}' "$jobs" "$work/$1-clock-jobs.go" "$clock/time.go" "$work/$1-clock-time.go" "$clock/test_shift.go" "$work/$1-clock-shift.go" > "$work/$1-clock.json"
  (cd "$2" && go build -overlay "$work/$1-clock.json" -o "$work/$1-clock.new" ./cmd/flawforge) && mv "$work/$1-clock.new" "$work/$1-clock"
  # A round believes that a finding is gone when its host was quiet for minutes, and reads the agents once an hour. The same
  # program with seconds instead, for the test with rounds: nothing else in it is different.
  from=$(cd "$2" && pwd)/internal/scan/wazuh.go
  sed 's/cmp\.Or(c\.Pace\.Quiet, 5\*time\.Minute)/cmp.Or(c.Pace.Quiet, time.Second)/; s/cmp\.Or(c\.Pace\.Rest, 6\*time\.Hour)/cmp.Or(c.Pace.Rest, time.Second)/' "$from" > "$work/$1.go"
  [ "$(diff "$from" "$work/$1.go" | grep -c '^>')" = 2 ] || { echo "the pace of the rounds of $1 is not where it was" >&2; exit 1; }
  list=${from%wazuh.go}listen.go
  sed 's/listEvery = time\.Hour$/listEvery = time.Second/' "$list" > "$work/$1-list.go"
  ! cmp -s "$list" "$work/$1-list.go" || { echo "how often $1 reads the agents is not where it was" >&2; exit 1; }
  printf '{"Replace":{"%s":"%s","%s":"%s"}}' "$from" "$work/$1.go" "$list" "$work/$1-list.go" > "$work/$1.json"
  (cd "$2" && go build -overlay "$work/$1.json" -o "$work/$1-quick.new" ./cmd/flawforge) && mv "$work/$1-quick.new" "$work/$1-quick"
}
for v in "$@" $to; do
  [ -x "$work/$v" ] && [ -x "$work/$v-clock" ] && [ -x "$work/$v-quick" ] && continue
  rm -rf "$work/src-$v"; mkdir "$work/src-$v"; git -C "$root" archive "$v" | tar -x -C "$work/src-$v"; build "$v" "$work/src-$v"; echo "built $v"
done
[ -n "$to" ] || { rm -f "$work/this" "$work/this-quick"; build this "$root"; }
cd "$root"
UPGRADE_FROM="$*" UPGRADE_TO=$to UPGRADE_PROGRAMS="$work" go test -count=1 -timeout 5h -parallel "${UPGRADE_PARALLEL:-4}" -v -run "$part" ./tests/upgrade
