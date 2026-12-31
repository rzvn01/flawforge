package app

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"html/template"
	"io"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

//go:embed evidence.html
var evidenceText string

var evidencePage = template.Must(template.New("evidence").Parse(evidenceText))

type evidenceRow struct {
	Name, Deadline, Then, New, Back, Fixed, OnTime, Late, Gone, Now string
}

// known writes a figure, or that nobody recorded it.
func known(n *int) string {
	if n == nil {
		return "not known"
	}
	return thousands(*n)
}

// page writes index.html. It comes after the files, because it has their checksums.
func (x *evidence) page(context.Context) error {
	m, set := x.m, x.w.Settings
	column := func(name string, c *string) string {
		if c == nil {
			return name
		}
		return name + " (" + *c + ")"
	}
	row := func(name, deadline string, b *Moves, l evidenceLevel) evidenceRow {
		return evidenceRow{name, deadline, known(b.Then), thousands(b.New), thousands(b.Reopened), thousands(l.Fixed), thousands(l.OnTime), thousands(l.Fixed - l.OnTime), thousands(l.Gone), known(b.Now)}
	}
	var levels []evidenceRow
	var all evidenceLevel
	for i, level := range slices.Backward(triage.Levels) {
		l := x.levels[i]
		all.Fixed, all.OnTime, all.Gone = all.Fixed+l.Fixed, all.OnTime+l.OnTime, all.Gone+l.Gone
		levels = append(levels, row(string(level), several(set.SLA.Days[level], "day"), &m.Balance.Levels[i], l))
	}
	levels = append(levels, row("All", "", &m.Balance.All, all))
	decided := len(x.closing) + x.unclosed
	at, err := x.create("index.html")
	if err != nil {
		return err
	}
	sum := sha256.New()
	to := bufio.NewWriter(io.MultiWriter(at, sum))
	if err := cmp.Or(evidencePage.Execute(to, map[string]any{
		"Period": x.Period, "Made": x.w.Now().UTC().Format("2006-01-02 15:04"), "By": cmp.Or(x.User.Name, x.User.Actor), "Version": x.Version, "Since": value(m.Since), "Admin": x.User.Admin,
		"Complete": x.complete, "Early": x.complete > x.Period.First, "Hosts": thousands(x.hosts), "Idle": thousands(x.idle), "Unsure": x.unsure, "Looks": x.looks, "Unscanned": x.unscanned, "Unchecked": x.unchecked(), "MoreUnscanned": x.idle - len(x.unscanned),
		"Then": column("At the start", m.Balance.ThenDay), "Now": column("At the end", m.Balance.NowDay), "Levels": levels, "NotFixed": m.Repairs.NotFixed.text(), "Sources": m.Sources,
		"OpenThen": known(m.Open.Then), "OpenNow": known(m.Open.Now), "LateThen": known(m.Overdue.Then), "LateNow": known(m.Overdue.Now),
		"Accepted": thousands(m.Accepted.Findings), "OtherDecisions": thousands(m.Accepted.Others), "Exploited": set.SLA.KEV, "Share": set.SLA.CriticalShare, "DeadlineRules": deadlineLines(set), "OwnDeadlines": slices.ContainsFunc(x.w.own, func(d *triage.Deadlines) bool { return d != nil }),
		"Decided": thousands(decided), "Claimed": x.claimed, "Closing": x.closing, "Unclosed": x.unclosed,
		"Approval": map[string]string{"": "no approval is needed", "off": "no approval is needed", "analyst": "a second person", "admin": "an administrator who is another person"}[set.Approval],
		"Reason":   map[string]string{"": "for none of them", "off": "for none of them", "critical": "for critical and known exploited findings", "always": "for all of them"}[set.Reason],
		"Ruled":    x.ruled[:min(mostShownRules, len(x.ruled))], "MoreRuled": max(0, len(x.ruled)-mostShownRules),
		"SignIn": x.SignIn, "Accounts": x.accounts, "Accessed": x.accessed, "Files": x.files, "Later": thousands(x.later), "KeepDays": x.KeepDays,
	}), to.Flush()); err != nil {
		return err
	}
	x.files = append(x.files, evidenceFile{"index.html", "", 0, hex.EncodeToString(sum.Sum(nil))})
	return nil
}

// unchecked says on how many hosts, of those that the person may see, the system itself seems not to be checked today, and
// on how many flaws of the kernel can be missing.
func (x *evidence) unchecked() string {
	in := make([]bool, len(x.w.Inv.Hosts))
	for n := range in {
		in[n] = x.may(x.w.Inv.Hosts[n].ID)
	}
	var out []string
	if u := x.w.unchecked(in); u != nil {
		out = append(out, several(u.Hosts, "host")+". "+u.text())
	}
	if n := x.w.kernelGap(in); n > 0 {
		out = append(out, several(n, "host")+". "+kernelGapText)
	}
	return strings.Join(out, ". ")
}
