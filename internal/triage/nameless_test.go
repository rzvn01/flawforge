package triage

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

// Two hosts with the same system have a CVE. Wazuh names the package on one of them and not on the other. When the finding
// of the other goes, the package of its neighbour is not there: that says nothing, because it never came from it.
func TestAFindingWithoutAPackage(t *testing.T) {
	const os = "Ubuntu 22.04"
	read := func(records ...string) *Inventory {
		b := NewBuilder()
		for _, id := range []string{"001", "002"} {
			add(t, b, Host{ID: id + "@h", Name: "h", OS: os}, Record{CVE: "other", Package: "other"})
		}
		for _, r := range records {
			id, pkg, _ := strings.Cut(r, " ")
			add(t, b, Host{ID: id + "@h", Name: "h", OS: os}, Record{CVE: "X", Package: pkg, Version: "1", Condition: "Package less than 2", Evaluating: true})
		}
		return b.Finish(time.Now())
	}
	site := read() // at the time of the verdict
	verdict := func(prev *Inventory, id string) Verdict {
		h := &prev.Hosts[prev.Host(id+"@h")]
		p := Pending{Change: Change{CVE: "X", Host: h.ID}, Family: OSFamily(os), Programs: prev.ProgramsOf("X", h)}
		got, _ := p.verdict(site, map[string]map[string][]string{"001": {"openssl": {"2"}}, "002": {"openssl": {"2"}}})
		return got
	}
	// why it is open when none of the packages is in the list
	missing := func(prev *Inventory) string {
		h := &prev.Hosts[prev.Host("001@h")]
		p := Pending{Change: Change{CVE: "X", Host: h.ID}, Family: OSFamily(os), Programs: prev.ProgramsOf("X", h)}
		if got, left := p.verdict(site, map[string]map[string][]string{"001": {"bash": {"5"}}}); got == Unsure {
			return left.Reason
		}
		return "not open"
	}
	again := func(inv *Inventory) *Inventory {
		data, err := Encode(inv)
		if err != nil {
			t.Fatal(err)
		}
		out, err := Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	mixed := read("001 openssl", "002 ")
	both := read("001 openssl", "001 ", "002 openssl")
	replaced := func(prev, part *Inventory, how How) *Inventory {
		next, _ := Merge(prev, part, []How{how, how}, false)
		return next
	}
	for what, c := range map[string]struct {
		inv  *Inventory
		id   string
		want Verdict
	}{
		"its own package is updated":                {mixed, "001", Gone},
		"it never had one":                          {mixed, "002", Unsure},
		"stored and loaded, its own":                {again(mixed), "001", Gone},
		"stored and loaded, none":                   {again(mixed), "002", Unsure},
		"one record had a package and one had none": {again(both), "001", Unsure},
		"the neighbour of that one":                 {again(both), "002", Gone},
		"read again, and now it has one":            {replaced(mixed, read("001 openssl", "002 openssl"), Replace), "002", Gone},
		"only added to":                             {replaced(mixed, read("001 openssl", "002 openssl"), Grow), "002", Unsure},
		"added to a good one":                       {replaced(read("001 openssl", "002 openssl"), mixed, Grow), "002", Unsure},
	} {
		if got := verdict(c.inv, c.id); got != c.want {
			t.Errorf("%s: verdict %d, want %d", what, got, c.want)
		}
		if i := c.inv.CVE("X"); c.inv.CVEs[i].Evaluating < 2 || c.inv.CVEs[i].Evaluating > 3 {
			t.Errorf("%s: %d records under evaluation", what, c.inv.CVEs[i].Evaluating)
		}
	}
	// An inventory that an earlier version stored does not know it. A complete read does.
	old, err := Decode(withoutNote(t, encoded(read("001 openssl", "002 openssl"))))
	if err != nil {
		t.Fatal(err)
	}
	if got := missing(old); got != WhyNotNoted {
		t.Errorf("stored by an earlier version, and all records of the site have a package: %q", got)
	}
	site = read("002 ")
	if got := missing(old); got != WhyNotNoted {
		t.Errorf("stored by an earlier version: %q", got)
	}
	if got := missing(again(old)); got != WhyNotNoted {
		t.Errorf("and stored again: %q", got)
	}
	if next := replaced(old, read("001 openssl", "002 openssl"), Replace); missing(next) != WhySignedIn || verdict(next, "001") != Gone || !Same(next, replaced(old, read("001 openssl", "002 openssl"), Replace)) {
		t.Error("read again after the update")
	}
}

// withoutNote makes the first frame of a stored inventory as an earlier version wrote it.
func withoutNote(t *testing.T, data []byte) []byte {
	t.Helper()
	size := binary.BigEndian.Uint32(data)
	zip, err := gzip.NewReader(bytes.NewReader(data[4 : 4+size]))
	if err != nil {
		t.Fatal(err)
	}
	head, err := io.ReadAll(zip)
	if err != nil || !bytes.Contains(head, []byte(`,"own":1`)) {
		t.Fatal(err, string(head))
	}
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(bytes.Replace(head, []byte(`,"own":1`), nil, 1))
	w.Close()
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(out.Len())), out.Bytes()...), data[4+size:]...)
}

// An earlier version stored the finding without a note. It came from one of the packages that hosts with the same system
// have it in, or from none: so none of them proves a repair, and one that still has the flaw decides.
func TestAFindingThatNobodyNoted(t *testing.T) {
	const os = "Red Hat Enterprise Linux 9.4 (Plow)"
	b := NewBuilder()
	hosts := []Host{{ID: "001@h", Name: "h", OS: os}, {ID: "002@h", Name: "h", OS: os}}
	const limit = "Package less than 7.76.1-9.el9"
	for _, h := range hosts {
		for _, r := range []Record{{CVE: "one", Package: "curl", Condition: limit}, {CVE: "two", Package: "curl", Condition: limit}, {CVE: "two", Package: "libcurl", Condition: limit}} {
			r.Version = "7.76.1-1.el9"
			add(t, b, h, r)
		}
	}
	noted := b.Finish(time.Now())
	old, err := Decode(withoutNote(t, encoded(noted)))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := Decode(encoded(old))
	if err != nil || !bytes.Equal(encoded(stored), encoded(old)) || !Same(stored, old) {
		t.Fatal("the note changes when it is stored", err)
	}
	const good, bad = "7.76.1-9.el9", "7.76.1-1.el9"
	for _, c := range []struct {
		what, cve  string
		there      map[string][]string
		known, old Verdict // when it was noted, and when it was not
	}{
		{"repaired", "one", map[string][]string{"curl": {good}}, Gone, Unsure},
		{"as before", "one", map[string][]string{"curl": {bad}}, There, There},
		{"not there, which proves nothing", "one", map[string][]string{"bash": {"5"}}, Unsure, Unsure},
		{"both are repaired", "two", map[string][]string{"curl": {good}, "libcurl": {good}}, Gone, Unsure},
		{"one is repaired, and one is not there", "two", map[string][]string{"curl": {good}}, Unsure, Unsure},
		{"one is repaired, and one is not", "two", map[string][]string{"curl": {good}, "libcurl": {bad}}, There, There},
		{"an old one beside the repaired one", "one", map[string][]string{"curl": {good, bad}}, There, There},
		{"neither is there", "two", map[string][]string{"bash": {"5"}}, Unsure, Unsure},
	} {
		check(t, c.what+", noted", noted, c.cve, os, c.there, c.known)
		check(t, c.what, old, c.cve, os, c.there, c.old)
		check(t, c.what+", stored again", stored, c.cve, os, c.there, c.old)
	}
	for i := range old.CVEs {
		if old.CVEs[i].Evaluating != noted.CVEs[i].Evaluating {
			t.Error("the count of records under evaluation changed")
		}
	}
}

func check(t *testing.T, what string, inv *Inventory, cve, os string, there map[string][]string, want Verdict) {
	t.Helper()
	h := &inv.Hosts[inv.Host("001@h")]
	p := Pending{Change: Change{CVE: cve, Host: h.ID}, Family: OSFamily(os), Programs: inv.ProgramsOf(cve, h)}
	next := NewBuilder()
	next.AddHost(&Host{ID: h.ID, Name: h.Name, OS: os})
	add(t, next, Host{ID: "009@x", Name: "x", OS: os}, Record{CVE: cve}) // so the site has records without a package
	if got, left := p.verdict(next.Finish(time.Now()), map[string]map[string][]string{"001": there}); got != want {
		t.Errorf("%s: verdict %d %+v, want %d", what, got, left, want)
	}
}

// Nobody knows whether a finding of an earlier version had a package, also when all records of the site have one now.
func TestWhatTheSiteSaysAboutOldFindings(t *testing.T) {
	const os, limit = "Ubuntu 24.04", "Package less than 2"
	read := func(records ...Record) *Inventory {
		b := NewBuilder()
		add(t, b, Host{ID: "001@a", Name: "a", OS: os}, Record{CVE: "else", Package: "bash", Version: "5"})
		for _, r := range records {
			add(t, b, Host{ID: "002@b", Name: "b", OS: os}, r)
		}
		return b.Finish(time.Now())
	}
	curl, lib := Program{Name: "curl", Condition: limit, Versions: "1"}, Program{Name: "libcurl", Condition: limit, Versions: "1"}
	gone, one, both := map[string][]string{"bash": {"5"}}, map[string][]string{"curl": {"2"}, "libcurl": {"1"}}, map[string][]string{"curl": {"2"}, "libcurl": {"2"}}
	named, other, same := read(), read(Record{CVE: "Y"}), read(Record{CVE: "X"})
	unknown := read()
	unknown.Unnamed = nil // no complete read has counted them
	for _, c := range []struct {
		what     string
		now      *Inventory
		programs []Program
		there    map[string][]string
		want     Verdict
		reason   string
	}{
		{"all records have a package, and it is gone", named, []Program{curl}, gone, Unsure, WhyNotNoted},
		{"all records have a package, and both are gone", named, []Program{curl, lib}, gone, Unsure, WhyNotNoted},
		{"all records have a package, and one is not repaired", named, []Program{curl, lib}, one, There, ""},
		{"all records have a package, and nobody knows this one", named, []Program{{Name: unknownPackage, System: true}}, gone, System, ""},
		{"another CVE has a record without one", other, []Program{curl}, gone, Unsure, WhyNotNoted}, // perhaps this one had none too
		{"another CVE has one, and this is repaired", other, []Program{curl}, both, Unsure, WhyNotNoted},
		{"another CVE has one, and this can be from two packages", other, []Program{curl, lib}, gone, Unsure, WhyNotNoted},
		{"this CVE has a record without one", same, []Program{curl}, gone, Unsure, WhyNotNoted},
		{"this CVE has one, and both are repaired", same, []Program{curl, lib}, both, Unsure, WhyNotNoted},
		{"not counted", unknown, []Program{curl}, gone, Unsure, WhyNotNoted},
		{"not counted, and one is not repaired", unknown, []Program{curl, lib}, one, There, ""},
	} {
		p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Programs: slices.Clone(c.programs)}
		p.Programs[len(p.Programs)-1].Guess = true
		stored, err := Decode(encoded(c.now))
		if err != nil {
			t.Fatal(err)
		}
		for _, now := range []*Inventory{c.now, stored} {
			if got, left := p.verdict(now, map[string]map[string][]string{"001": c.there}); got != c.want || left.Reason != c.reason {
				t.Errorf("%s: verdict %d %+v, want %d %s", c.what, got, left, c.want, c.reason)
			}
		}
	}
	// Reads of a few hosts add to the count, and only a complete one that found something begins anew.
	old, err := Decode(withoutNote(t, encoded(named)))
	if err != nil {
		t.Fatal(err)
	}
	old.Unnamed = nil
	merged := func(prev, part *Inventory, full bool) *Inventory {
		next, _ := Merge(prev, part, make([]How, len(part.Hosts)), full)
		return next
	}
	count := func(inv *Inventory) int {
		if inv.Unnamed == nil {
			return -1
		}
		return *inv.Unnamed
	}
	before, err := Decode(withoutNote(t, encoded(same))) // its CVE X has no package at all
	if err != nil {
		t.Fatal(err)
	}
	before.Unnamed = nil
	many := read(Record{CVE: "A", Package: "p"}, Record{CVE: "B", Package: "p"}, Record{CVE: "C", Package: "p"})
	many.Unnamed = nil
	empty := NewBuilder().Finish(time.Now())
	for what, c := range map[string][2]int{
		"some hosts after the update":  {count(merged(old, named, false)), -1},
		"everything":                   {count(merged(old, named, true)), 0},
		"everything, with one":         {count(merged(old, same, true)), 1},
		"some hosts, with one":         {count(merged(named, same, false)), 1},
		"some hosts, without":          {count(merged(same, named, false)), 1},
		"everything again, without":    {count(merged(same, named, true)), 1}, // findings from before can still wait
		"the last ones went before":    {count(merged(before, named, true)), 1},
		"nothing at all":               {count(merged(old, empty, true)), -1},
		"far less than there was":      {count(merged(many, named, true)), -1},
		"nothing at all, counted once": {count(merged(same, empty, true)), 1},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: %d records without a package, want %d", what, c[0], c[1])
		}
	}
	if Same(named, unknown) {
		t.Error("an inventory that was counted is not stored")
	}
}

// The record of a host had no package, a neighbour with the same system has the CVE in one that it never had, and then the
// record goes although nothing was repaired. An earlier version stored it, so nothing says any more what it was like.
func TestARecordWithoutAPackageGoesBesideANeighbour(t *testing.T) {
	const os = "Ubuntu 24.04"
	mine, near := Record{CVE: "X"}, Record{CVE: "X", Package: "app", Version: "1", Condition: "Package less than 2"}
	read := func(own, elsewhere bool) *Inventory {
		b := NewBuilder()
		add(t, b, Host{ID: "001@a", Name: "a", OS: os}, Record{CVE: "else", Package: "bash", Version: "5"})
		if own {
			add(t, b, Host{ID: "001@a", Name: "a", OS: os}, mine)
		}
		add(t, b, Host{ID: "002@b", Name: "b", OS: os}, near)
		if elsewhere {
			add(t, b, Host{ID: "003@c", Name: "c", OS: os}, Record{CVE: "Y"})
		}
		return b.Finish(time.Now())
	}
	for what, c := range map[string]struct{ before, after bool }{
		"another record without one stays":             {true, true},
		"all of them go before the first read":         {true, false},
		"it was the only one of the site":              {false, false},
		"another one comes with the first read itself": {false, true},
	} {
		prev, err := Decode(withoutNote(t, encoded(read(true, c.before))))
		if err != nil {
			t.Fatal(err)
		}
		prev.Unnamed = nil
		part := read(false, c.after)
		next, _ := Merge(prev, part, make([]How, len(part.Hosts)), true)
		h := &prev.Hosts[prev.Host("001@a")]
		p := Pending{Change: Change{CVE: "X", Host: h.ID}, Family: OSFamily(os), Programs: prev.ProgramsOf("X", h)}
		for range 2 {
			if got, left := p.verdict(next, map[string]map[string][]string{"001": {"bash": {"5"}}}); got != Unsure || left.Reason != WhyNotNoted {
				t.Errorf("%s: verdict %d %+v", what, got, left)
			}
			again := read(false, false) // a day later none is left
			next, _ = Merge(next, again, make([]How, len(again.Hosts)), true)
		}
	}
}
