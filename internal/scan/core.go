package scan

import (
	"context"
	"errors"
	"log/slog"
	"math/bits"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The connection of an agent can break while Wazuh reads its list of programs. Then a part of them is missing in the index
// for good, and nothing in Wazuh says so. The part is one piece in the order of a hash, so it hits all kinds of packages,
// also those without which a system does not work. When one of these was there and is not any more, the list has lost a
// part. Nobody removes them, and no time makes such a list a whole one.

// Packages that every installation has, in all supported releases. Each name has its place in ListSize.Core, so new ones
// only go to the end, and no more than 64 have room. A package that a later release does without must not be here: "login"
// belongs to every Debian before 13, and "bsdutils" to every Ubuntu before 26.04.
var (
	coreOfDebian = strings.Fields(`base-files base-passwd bash coreutils dash debianutils diffutils dpkg findutils grep gzip hostname
		init-system-helpers libacl1 libaudit-common libaudit1 libblkid1 libbz2-1.0 libc-bin libc6 libcap-ng0 libcrypt1
		libdebconfclient0 libgcc-s1 liblzma5 libmount1 libpam-modules libpam-modules-bin libpam-runtime libpam0g libpcre2-8-0 libselinux1
		libsmartcols1 libsystemd0 libtinfo6 libudev1 libuuid1 libzstd1 ncurses-base ncurses-bin perl-base sed sysvinit-utils tar util-linux
		zlib1g wazuh-agent`)
	coreOfRedHat = strings.Fields(`audit-libs basesystem bash bzip2-libs coreutils coreutils-common expat filesystem glibc glibc-common gmp grep
		gzip libacl libattr libblkid libcap libcap-ng libfdisk libgcc libmount libseccomp libselinux libsemanage libsepol libsmartcols libuuid
		libxcrypt libzstd lua-libs lz4-libs ncurses-base ncurses-libs openssl-libs pam pcre2 popt readline rpm rpm-libs sed setup
		shadow-utils systemd systemd-libs systemd-pam util-linux xz-libs wazuh-agent`)
	// The agent itself is in every list of Windows. On Linux it can be installed without a package.
	coreOfWindows = []string{"Wazuh Agent"}
	coreOfOthers  = []string{"wazuh-agent"}

	debian = regexp.MustCompile(`(?i)^(?:debian gnu/linux 1[1-3]|debian 1[1-3]|ubuntu 2[0246]\.04)\b`)
	redHat = regexp.MustCompile(`(?i)^(?:red hat enterprise linux|rocky linux|almalinux|centos stream|centos linux) (?:8|9|10)\b`)
)

// coreOf returns the packages that a system always has, and which of them, by their place, belong to every list. The others
// count only when the host has shown them: a list can have been cut long before anybody looked at it.
func coreOf(family string) (names []string, always uint64) {
	switch {
	case debian.MatchString(family):
		return coreOfDebian, 1<<(len(coreOfDebian)-1) - 1
	case redHat.MatchString(family):
		return coreOfRedHat, 1<<(len(coreOfRedHat)-1) - 1
	case strings.Contains(family, "Windows"):
		return coreOfWindows, 1
	case family == "" || family == "Unknown" || strings.HasPrefix(family, "macOS"):
		return nil, 0
	}
	return coreOfOthers, 0
}

// Lost returns the packages that a host has shown and that are missing in its list now. All tells that none of them is left:
// then its package database cannot be read.
func (s ListSize) Lost() (names []string, all bool) {
	core, _ := coreOf(s.OS)
	for i, name := range core {
		if s.Lacks>>i&1 > 0 {
			names = append(names, name)
		}
	}
	return names, s.Lacks > 0 && s.Lacks == s.Core && len(core) > 1
}

// lost says for the pages which lists have lost a part.
func (w *Wazuh) lost() (out map[string]string) {
	for id, s := range w.lists {
		names, all := s.Lost()
		if len(names) == 0 {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		if out[id] = names[0]; all {
			out[id] = triage.NoPackages
		}
	}
	return out
}

// knowSystems notes the system of each agent, for the next count.
func (w *Wazuh) knowSystems(inv *triage.Inventory) {
	if inv == nil {
		return
	}
	w.known, w.families = inv, make(map[string]string, len(inv.Hosts))
	for n := range inv.Hosts {
		if h := &inv.Hosts[n]; h.OS != "" {
			w.families[triage.AgentID(h.ID)] = triage.OSFamily(h.OS)
		}
	}
}

// letGo forgets the inventory of before at the end of a read. The next read brings its own, and meanwhile another one can be
// in use, from another replica for example. Then the whole earlier one would stay in memory beside it.
func (w *Wazuh) letGo() { w.known = nil }

// lookForCore finds the lists in which packages are missing that every system needs. One question for each kind of system
// says how many of them each agent has, and only when that number has changed, the names are asked for.
func (w *Wazuh) lookForCore(ctx context.Context) error {
	next, changed := make(map[string]ListSize, len(w.lists)), false
	kinds := map[*string][]string{} // the agents, by the first name of their list
	for id, s := range w.lists {
		if family := w.families[id]; family != "" && s.OS != family {
			s.OS, s.Core, s.Lacks, s.Without = family, 0, 0, 0 // another release does without other packages
			changed = true
		}
		if core, _ := coreOf(s.OS); core != nil {
			kinds[&core[0]] = append(kinds[&core[0]], id)
		}
		next[id] = s
	}
	for _, core := range [][]string{coreOfDebian, coreOfRedHat, coreOfWindows, coreOfOthers} {
		agents := kinds[&core[0]]
		if len(agents) == 0 {
			continue
		}
		has, err := w.howManyOf(ctx, core)
		if err != nil {
			return err
		}
		// A list without any of them is one of another kind. Of Windows there is one name only, so another host has to have it.
		expected := func(id string) uint64 {
			s := next[id]
			_, always := coreOf(s.OS)
			if len(core) > 1 && has[id] == 0 || len(has) == 0 {
				return 0
			}
			return always &^ s.Without
		}
		agents = slices.DeleteFunc(agents, func(id string) bool {
			s, always := next[id], expected(id)
			return has[id] == bits.OnesCount64(s.Core&^s.Lacks) && s.Core&always == always
		})
		slices.Sort(agents)
		for some := range slices.Chunk(agents, mostAgents) {
			there := &versions{of: map[string]map[string][]string{}, n: map[string]int{}, size: map[string]int{}, asked: map[string]bool{}}
			for _, name := range core {
				there.asked[triage.Alike(name)] = true
			}
			for _, id := range some {
				there.of[id] = map[string][]string{}
			}
			if err := w.versions(ctx, []object{{"terms": object{w.form.id: bare(some...)}}, {"terms": object{"package.name": core}}}, there); err != nil {
				return err
			}
			for _, id := range some {
				s, now := next[id], uint64(0)
				for i, name := range core {
					if len(there.of[id][name]) > 0 {
						now |= 1 << i
					}
				}
				s.Core |= now | expected(id)
				s.Lacks = s.Core &^ now
				next[id], changed = s, true
			}
		}
	}
	forgive(next)
	if !changed {
		return nil
	}
	if w.Memory != nil {
		if err := w.Memory.SetSizes(ctx, next); err != nil {
			return err
		}
	}
	w.lists = next
	return nil
}

// forgive takes a package off that most hosts with a system have lost. Then an update of the system does without it, and
// the lists are whole.
func forgive(lists map[string]ListSize) {
	type system struct {
		hosts int
		lost  [64]int
	}
	all := map[string]*system{}
	for _, s := range lists {
		if s.Core == 0 || s.Lacks == s.Core && bits.OnesCount64(s.Core) > 1 {
			continue
		}
		if all[s.OS] == nil {
			all[s.OS] = &system{}
		}
		x := all[s.OS]
		x.hosts++
		for left := s.Lacks; left > 0; left &= left - 1 {
			x.lost[bits.TrailingZeros64(left)]++
		}
	}
	for family, x := range all {
		names, _ := coreOf(family)
		wrong := uint64(0)
		for i, n := range x.lost {
			if n >= 5 && 2*n > x.hosts {
				wrong |= 1 << i
				slog.Warn("A package that every installation should have is missing on most hosts with this system, so it says nothing about their lists. Please report this to the project.", "package", names[i], "system", family)
			}
		}
		if wrong == 0 {
			continue
		}
		for id, s := range lists {
			if s.OS == family {
				s.Core, s.Lacks, s.Without = s.Core&^wrong, s.Lacks&^wrong, s.Without|wrong
				lists[id] = s
			}
		}
	}
}

// howManyOf counts how many of these packages the list of each agent has.
func (w *Wazuh) howManyOf(ctx context.Context, names []string) (map[string]int, error) {
	var got struct {
		page[struct{}]
		Aggregations struct {
			Agents struct {
				Buckets []struct {
					Key   string
					Names struct{ Value int }
				}
			}
		}
	}
	err := w.send(ctx, http.MethodPost, "/"+w.form.programs+"/_search", object{"size": 0, "query": object{"terms": object{"package.name": names}}, "aggs": object{"agents": object{
		"terms": object{"field": w.form.id, "size": 60000}, "aggs": object{"names": object{"cardinality": object{"field": "package.name", "precision_threshold": 1000}}}}}}, &got, time.Minute)
	if err == nil && !got.complete() {
		err = errors.New("partial index result")
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(got.Aggregations.Agents.Buckets))
	for _, b := range got.Aggregations.Agents.Buckets {
		out[w.own(b.Key)] = b.Names.Value
	}
	return out, nil
}
