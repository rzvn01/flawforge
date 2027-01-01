package app

import (
	"cmp"
	"maps"
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// TopHost is a host with past-due findings, for the overview and the team pages.
type TopHost struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"` // image or app
	Group    string `json:"group"`
	Overdue  int    `json:"overdue"`
	Critical int    `json:"critical"`
	Open     int    `json:"open"`
}

// AgentCount says how many hosts report and how many do not.
type AgentCount struct {
	Total    int                        `json:"total"`
	ByStatus map[triage.AgentStatus]int `json:"byStatus"`
	NoData   int                        `json:"noData"`
	Clean    int                        `json:"clean"`
	// Those of NoData without a list of programs: nothing was checked there.
	NoPrograms int `json:"noPrograms"`
	// Hosts whose list of programs has lost a part.
	ListLost int `json:"listLost,omitempty"`
	// Hosts with findings about versions that they do not have any more, and hosts without any for one that has some elsewhere.
	ReportedOld int `json:"reportedOld,omitempty"`
	NotJudged   int `json:"notJudged,omitempty"`
	// Hosts on which flaws of the kernel can be missing.
	KernelGap int `json:"kernelGap,omitempty"`
}

// Team is an owner team, or something else that has a name.
type Team struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Figures are the numbers of the overview and of the menu. What needs the database is added by the caller.
type Figures struct {
	TopHosts          []TopHost       `json:"topHosts"`
	CriticalHosts     int             `json:"criticalHosts"`
	LateHosts         int             `json:"lateHosts"`
	CriticalKinds     map[string]int  `json:"criticalKinds"` // the hosts, images and apps behind CriticalHosts
	LateKinds         map[string]int  `json:"lateKinds"`
	ActiveDecisions   int             `json:"activeDecisions"`
	Unconfirmed       int             `json:"unconfirmed"`
	Unreported        int             `json:"unreported"` // open findings that nobody reports any more
	Unlisted          int             `json:"unlisted"`   // of these, those whose program is missing in the list of their host
	Overdue           int             `json:"overdue"`
	OverdueBySeverity [5]int          `json:"overdueBySeverity"`
	OpenBySeverity    [5]int          `json:"openBySeverity"`
	KEVCVEs           int             `json:"kevCVEs"`
	KEVPending        int             `json:"kevPending"`
	KEVOverdue        int             `json:"kevOverdue"`
	Totals            [9]int          `json:"totals"`
	Severities        [5]int          `json:"severities"`
	ByStatus          [9][5]int       `json:"byStatus"`
	Groups            []string        `json:"groups"`
	Hosts             int             `json:"hosts"` // with images and apps
	Kinds             map[string]int  `json:"kinds"`
	CVEs              int             `json:"cves"`
	Total             int             `json:"total"`
	Critical          int             `json:"critical"`
	PendingCVEs       int             `json:"pendingCVEs"`
	Records           *int            `json:"records"`
	Agents            *AgentCount     `json:"agents"`
	Unchecked         *Unchecked      `json:"unchecked"` // null when there are none
	Coverage          *Coverage       `json:"coverage"`  // how many hosts were scanned lately
	Priority          []Vulnerability `json:"priority"`
	// The updates worth doing first, in the order of the patch plan. The pages show the plan itself; this is for scripts.
	Updates      []*Package `json:"updates"`
	Revision     int        `json:"revision"`
	Expiring     int        `json:"expiring"`
	Waiting      int        `json:"waiting"`
	ToApprove    int        `json:"toApprove"`
	Owners       []Team     `json:"owners"`
	HostRules    int        `json:"hostRules"`
	ContextRules int        `json:"contextRules"`
	Exposed      bool       `json:"exposedHosts" about:"Whether any host is marked as reachable from the internet."`
	Windows      bool       `json:"windows" about:"Whether a rule gives some hosts a maintenance window."`
	// Whether a rule gives some of these hosts other deadlines than the normal ones.
	OwnDeadlines bool `json:"ownDeadlines,omitempty"`
	MyHosts      int  `json:"myHosts"`
	Mine         int  `json:"mine"`
	Work         Work `json:"work"`
	// Nil without images.
	Versions *Versions `json:"versions,omitempty" about:"How much of the figures is about older versions of images, or about other tags of the same build. Missing without images."`
}

func topHost(w *World, s triage.HostSum) TopHost {
	h := &w.Inv.Hosts[s.N]
	return TopHost{h.ID, h.Name, h.Kind, h.Group, s.Overdue, s.Critical, s.Open}
}

// latest returns the hosts with the most past-due findings.
func (w *World) latest(count int, include func(n int) bool) []TopHost {
	var late []triage.HostSum
	for _, s := range w.Sum.Hosts {
		if s.Overdue > 0 && include(s.N) {
			late = append(late, s)
		}
	}
	slices.SortStableFunc(late, func(a, b triage.HostSum) int {
		return cmp.Or(b.Overdue-a.Overdue, b.Critical-a.Critical, triage.CompareText(w.Inv.Hosts[a.N].Name, w.Inv.Hosts[b.N].Name))
	})
	out := []TopHost{}
	for _, s := range late[:min(count, len(late))] {
		out = append(out, topHost(w, s))
	}
	return out
}

// Teams lists the owner teams by name.
func (w *World) Teams() []Team { return named(w.Settings.Owners) }

func named(names map[string]string) []Team {
	out := []Team{}
	for id, name := range names {
		out = append(out, Team{id, name})
	}
	slices.SortFunc(out, func(a, b Team) int { return cmp.Or(triage.CompareText(a.Name, b.Name), cmp.Compare(a.ID, b.ID)) })
	return out
}

// Figures counts everything the overview shows to a user.
func (w *World) Figures(u *User) *Figures {
	s := w.Sum
	f := &Figures{TopHosts: w.latest(6, func(int) bool { return true }), OverdueBySeverity: s.OverdueBy, OpenBySeverity: s.OpenBy, KEVOverdue: s.ExploitedOverdue, Totals: s.Totals, Severities: s.BySeverity, ByStatus: s.ByStatus,
		Hosts: len(w.Inv.Hosts), CVEs: len(w.Inv.CVEs), Total: w.Inv.Count(), PendingCVEs: len(s.Queue), Revision: w.Events.Len(), Waiting: len(s.Waiting) + w.setsWaiting(), Owners: w.Teams(),
		HostRules: len(w.Settings.HostOwners), ContextRules: len(w.Settings.HostContext), Exposed: slices.ContainsFunc(w.facts, func(f triage.Facts) bool { return f.Exposed }), Windows: slices.ContainsFunc(w.facts, func(f triage.Facts) bool { return f.Window != "" }), Priority: []Vulnerability{}, Updates: []*Package{}, Kinds: map[string]int{}, CriticalKinds: map[string]int{}, LateKinds: map[string]int{}}
	f.Versions, f.Work = w.versions(nil), w.all()
	f.OwnDeadlines = slices.ContainsFunc(w.own, func(d *triage.Deadlines) bool { return d != nil })
	groups := map[string]bool{}
	for _, h := range s.Hosts {
		groups[w.Inv.Hosts[h.N].Group] = true
		kind := kindOf(&w.Inv.Hosts[h.N])
		f.Kinds[kind]++
		if h.Critical > 0 {
			f.CriticalHosts++
			f.CriticalKinds[kind]++
		}
		if h.Overdue > 0 {
			f.LateHosts++
			f.LateKinds[kind]++
		}
	}
	f.Groups = slices.AppendSeq([]string{}, maps.Keys(groups)) // never null, also when there is nothing yet
	slices.Sort(f.Groups)
	for _, n := range s.OverdueBy {
		f.Overdue += n
	}
	f.Unlisted = w.unlisted
	for _, n := range w.lostOn {
		f.Unreported += n
	}
	for _, on := range s.Unconfirmed {
		f.Unconfirmed += len(on)
	}
	for _, r := range s.Rows {
		f.Critical += r.Critical
		if r.Exploited {
			f.KEVCVEs++
			if r.Pending > 0 {
				f.KEVPending++
			}
		}
	}
	soon := isoDay(w.today() + 14)
	for _, e := range s.Active {
		st := value(s.ByEvent[e.ID])
		// A marked fix the scanner confirmed covers no host any more: it is done, not active.
		if e.State != "Fixed" && e.State != triage.Checked || e.Future || st.Covered > 0 || st.Unconfirmed > 0 {
			f.ActiveDecisions++
		}
		if e.Expires != "" && e.Expires <= soon {
			f.Expiring++
		}
		if e.OwnerGroup != "" && st.Overdue > 0 && slices.Contains(u.Groups, e.OwnerGroup) {
			f.Mine++
		}
	}
	for _, l := range w.live {
		switch {
		case l.Asks(w.rules.Now):
			if w.mayApprove(u, l.event) {
				f.ToApprove++
			}
			continue
		case l.Expires != "" && l.Expires <= soon:
			f.Expiring++
		}
		f.ActiveDecisions++
	}
	for _, e := range s.Waiting {
		// An edit whose decision has ended can only be rejected, so there is nothing to approve.
		if w.mayApprove(u, e) && (e.Replaces == "" || byID(s.Active, e.Replaces) != nil) {
			f.ToApprove++
		}
	}
	for _, team := range w.teams {
		if team != "" && slices.Contains(u.Groups, team) {
			f.MyHosts++
		}
	}
	if w.Inv.Records > 0 {
		f.Records = &w.Inv.Records
	}
	f.Agents, f.Unchecked = w.agents(), w.unchecked(nil)
	f.Coverage = w.coverage(nil)
	for _, r := range s.Queue[:min(6, len(s.Queue))] {
		r.Total = r.AllHosts
		v := w.row(r)
		if w.apart()[r.CVE] != nil {
			v.Pkg, v.Multiple = w.listing(r.CVE, nil).name(&w.Inv.CVEs[r.CVE])
			v.Fixes = w.Inv.Among().Fixes(r.CVE, v.Pkg, w.positions(r.CVE))
		}
		v.Kinds = map[string]int{}
		for k, p := 0, int(w.Inv.First[r.CVE]); p < int(w.Inv.First[r.CVE+1]); k, p = k+1, p+1 {
			if on := w.Sum.Applied[r.CVE]; on == nil || on[k] == nil {
				v.Kinds[kindOf(&w.Inv.Hosts[w.Inv.On[p]])]++
			}
		}
		f.Priority = append(f.Priority, v)
	}
	for _, p := range w.packs() {
		if p.listed && p.Fixes.Pending > 0 {
			f.Updates = append(f.Updates, p)
		}
	}
	slices.SortStableFunc(f.Updates, byRisk)
	f.Updates = f.Updates[:min(6, len(f.Updates))]
	return f
}

func (w *World) agents() *AgentCount {
	if w.Inv.Agents == nil {
		return nil
	}
	a := &AgentCount{Total: *w.Inv.Agents, ByStatus: map[triage.AgentStatus]int{}}
	for _, s := range w.Sum.Hosts {
		h := &w.Inv.Hosts[s.N]
		if h.SeenBy()&triage.ByWazuh == 0 {
			continue
		}
		status := triage.AgentStatus("unknown")
		if h.Agent != nil {
			status = h.Agent.Status
		}
		a.ByStatus[status]++
		if w.Inv.ListInPart(h) {
			a.ListLost++
		}
		if w.Inv.ReportedOld(h).N > 0 {
			a.ReportedOld++
		}
		if w.Inv.NotJudged(h).N > 0 {
			a.NotJudged++
		}
		if h.KernelGap() {
			a.KernelGap++
		}
		if s.Total > 0 {
			continue
		}
		if h.HadFindings {
			a.Clean++
		} else {
			a.NoData++
			if w.Inv.WithoutPrograms(h) {
				a.NoPrograms++
			}
		}
	}
	return a
}
