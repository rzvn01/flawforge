package triage

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

// A verdict takes names, versions and limits apart that scanners have written, and one of them can always look like nothing
// that anybody has thought of. A mistake there must not stop a round or a report: this one finding stays open, nobody can
// tell, and all others get their verdict.

var failures = struct {
	sync.Mutex
	at map[string]time.Time // by what went wrong
}{at: map[string]time.Time{}}

// NotJudged says in the log that a verdict ended with a mistake of the program. The same one can concern thousands of
// findings, so it is said once an hour.
func NotJudged(cve string, problem any) {
	what, now := fmt.Sprint(problem), time.Now()
	failures.Lock()
	defer failures.Unlock()
	if last, ok := failures.at[what]; ok && now.Sub(last) < time.Hour {
		return
	}
	if len(failures.at) >= 100 {
		clear(failures.at)
	}
	failures.at[what] = now
	stack := debug.Stack()
	slog.Error("A finding could not be judged, so it stays open. This is a mistake in FlawForge. The same one is said once an hour.", "cve", cve, "error", what, "stack", string(stack[:min(len(stack), 3000)]))
}

// Judge decides what a missing finding means.
func Judge(m *Missing, e *Evidence) (o Outcome) {
	defer func() {
		if problem := recover(); problem != nil {
			NotJudged(m.CVE, problem)
			o = Outcome{Word: FateOpen, Why: WhyUnclear, Failed: true}
		}
	}()
	return judge(m, e)
}

// verdictOrOpen is the verdict about a finding that waits. The rest of it, outside of Judge, can fail at the same names, in
// the background and again at every start. Left names no program then, so the finding does not leave with the time either.
func (p *Pending) verdictOrOpen(now *Inventory, lists map[string]map[string][]string, heard *heard) (v Verdict, left Left) {
	defer func() {
		if problem := recover(); problem != nil {
			NotJudged(p.CVE, problem)
			v, left = Unsure, Left{Version: "unknown", Why: notCompared}
		}
	}()
	if beforeVerdict != nil {
		beforeVerdict(p)
	}
	list := lists[AgentID(p.Host)]
	if v, left = p.verdictWith(now, lists, heard); (v == Gone || v == Updated) && !p.provenBy(list) {
		return InPart, Left{Reason: partly(list)}
	}
	if v == Gone || v == Updated || v == Unsure {
		said, names := p.onlyMissing(now, list, heard)
		if said == "" && v != Unsure {
			said, names = p.SideBySide, linesOf(p.AwayOf) // as before
		}
		if said != "" {
			return Unsure, Left{Version: "unknown", Reason: WhySignedIn, Missing: names, Repaired: true, SideBySide: said, Why: said}
		}
	}
	if left.Proof != nil && (v == Gone || v == Updated) {
		left.Missing = left.Proof.Removed()
		// A new version that can be beside the old one, or has another name, proves nothing before the old one is surely gone.
		for _, x := range p.Programs {
			if !x.System && (len(list[x.Name]) == 0 || besideOthers(x.Name, list)) && slices.ContainsFunc(left.Proof.Seen, func(s Seen) bool { return s.Name == x.Name && s.Now != "" }) {
				left.Missing = append(left.Missing, x.Name)
			}
		}
	}
	return v, left
}

// markSystemsOrNot is markSystems, which takes the names apart too. The verdict tells then that nobody knows.
func (p *Pending) markSystemsOrNot(now *Inventory, h *heard) {
	defer func() {
		if problem := recover(); problem != nil {
			NotJudged(p.CVE, problem)
		}
	}()
	p.markSystems(now, h)
}

const notCompared = "FlawForge failed to compare it, see its log"

// Failed tells that nothing was compared, because of a mistake in FlawForge.
func (l *Left) Failed() bool { return l.Why == notCompared }

var beforeVerdict func(*Pending) // only for tests
