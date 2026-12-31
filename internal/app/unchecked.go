package app

import (
	"cmp"
	"slices"
)

// Unchecked are the hosts on which Wazuh reports no flaw of the operating system itself, by system. Their figures only
// count the flaws of programs.
type Unchecked struct {
	Hosts   int              `json:"hosts"`
	Systems []UncheckedHosts `json:"systems"`
}

type UncheckedHosts struct {
	Name  string `json:"name"`
	Hosts int    `json:"hosts"`
}

// unchecked counts them on some hosts, nil for all. It returns nil when there are none.
func (w *World) unchecked(in []bool) *Unchecked {
	count := map[string]int{}
	for n, name := range w.holes() {
		if name != "" && (in == nil || in[n]) {
			count[name]++
		}
	}
	if len(count) == 0 {
		return nil
	}
	out := &Unchecked{}
	for name, n := range count {
		out.Hosts += n
		out.Systems = append(out.Systems, UncheckedHosts{name, n})
	}
	slices.SortFunc(out.Systems, func(a, b UncheckedHosts) int { return cmp.Or(b.Hosts-a.Hosts, cmp.Compare(a.Name, b.Name)) })
	return out
}

// kernelGap counts the hosts on which flaws of the kernel can be missing, on some hosts or, with nil, on all.
func (w *World) kernelGap(in []bool) (n int) {
	for i := range w.Sum.Hosts {
		if at := w.Sum.Hosts[i].N; (in == nil || in[at]) && w.Inv.Hosts[at].KernelGap() {
			n++
		}
	}
	return n
}

const kernelGapText = "Wazuh stops reporting a flaw of the kernel of Red Hat Enterprise Linux 9 and CentOS Stream 9 once there is a fixed kernel, also on hosts without it. So the figures can lack flaws of the kernel there"

// text says it in the words of the report.
func (u *Unchecked) text() string {
	names := make([]string, len(u.Systems))
	for i, s := range u.Systems {
		names[i] = s.Name
	}
	return "Wazuh reports no flaw of the system itself on any host with " + listed(names) + ". It may not know this system, or all of them have every update"
}
