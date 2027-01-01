package app

import (
	"net/url"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A host that can be reached from the internet is marked and can be looked for. Its deadlines are those of every other host.
func TestReachableFromTheInternet(t *testing.T) {
	plain, s := config.Standard(), config.Standard()
	s.HostContext = []triage.FactRule{{Match: "pc1", Exposed: true}, {Match: "pc1", Window: "Sunday"}}
	before, w := worldOf(fixSite(true, true), plain, nil), worldOf(fixSite(true, true), s, nil)
	d, err := w.Detail("X")
	if err != nil {
		t.Fatal(err)
	}
	was, err := before.Detail("X")
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range d.Hosts {
		if on := h.ID == "pc1"; (h.Context != nil && h.Context.Exposed) != on || on && h.Context.Window != "Sunday" || value(h.Due) != value(was.Hosts[i].Due) {
			t.Errorf("%s: %+v, due %s", h.ID, h.Context, value(h.Due))
		}
	}
	list, err := w.List(url.Values{"exposed": {"yes"}}, &User{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || list.Findings == nil || *list.Findings != 1 {
		t.Errorf("%+v", list)
	}
	hosts := w.hosts(url.Values{"context": {"exposed"}}, &User{}, "")
	if len(hosts) != 1 || hosts[0].ID != "pc1" {
		t.Errorf("%+v", hosts)
	}
	if !w.Figures(&User{}).Exposed || before.Figures(&User{}).Exposed {
		t.Error("whether there is such a host is wrong")
	}
}
