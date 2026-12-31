package app

import (
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Versions says how much of the figures is about the same flaw in the same image once more: in an older version that a
// newer one has replaced and that nobody runs, or in another tag of a build that is counted already.
type Versions struct {
	Names    int `json:"names" about:"How many images there are when all versions of one count once."`
	Again    int `json:"again" about:"Images that are such a version or tag. versions=newest leaves them out of a list."`
	Findings int `json:"findings" about:"Findings on them. Every figure of the summary has them too."`
	Open     int `json:"open"`
	Pending  int `json:"pending"`
	Critical int `json:"critical" about:"Critical findings on them that await review."`
	Overdue  int `json:"overdue"`
}

// versions adds them up, for all hosts or a part of them. It is nil without any image.
func (w *World) versions(on func(n int) bool) *Versions {
	names := map[string]bool{}
	v := &Versions{}
	for _, s := range w.Sum.Hosts {
		h := &w.Inv.Hosts[s.N]
		if h.Image == nil || on != nil && !on(s.N) {
			continue
		}
		names[h.Image.Name] = true
		if h.Again() {
			v.Again++
			v.Findings += s.Total
			v.Open += s.Open
			v.Pending += s.Pending
			v.Critical += s.Critical
			v.Overdue += s.Overdue
		}
	}
	if v.Names = len(names); v.Names == 0 {
		return nil
	}
	return v
}

// ImageVersion is a version of an image on the page of another one.
type ImageVersion struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	At       time.Time `json:"at" about:"When it was built or pushed; without dated, when a scanner saw it first."`
	Dated    bool      `json:"dated"`
	Newest   bool      `json:"newest"`
	Older    bool      `json:"older" about:"There is a newer version, and nothing is known to run this one."`
	Runs     bool      `json:"runs"`
	Unproven int       `json:"unproven,omitempty" about:"Findings that a newer version does not have, although nothing proves a fix. They stay open here."`
	Same     bool      `json:"same" about:"The same build as the one that was asked for."`
	Total    int       `json:"total"`
	Open     int       `json:"open"`
	Overdue  int       `json:"overdue"`
}

const mostVersions = 100

// versionsOf lists all versions of an image, the newest first.
func (w *World) versionsOf(n int) (out []ImageVersion) {
	of := w.Inv.Hosts[n].Image
	if of == nil {
		return nil
	}
	for _, s := range w.Sum.Hosts {
		h := &w.Inv.Hosts[s.N]
		if i := h.Image; i != nil && i.Name == of.Name {
			out = append(out, ImageVersion{h.ID, h.Name, i.At, i.Dated, i.Newest, i.Older, i.Runs, i.Unproven, s.N != n && i.Build != "" && i.Build == of.Build, s.Total, s.Open, s.Overdue})
		}
	}
	slices.SortStableFunc(out, func(a, b ImageVersion) int {
		if c := b.At.Compare(a.At); c != 0 {
			return c
		}
		return triage.CompareText(a.Name, b.Name)
	})
	return out[:min(mostVersions, len(out))]
}

// hostOf finds a host by its ID. The history has fixes of an image under the name that all of its versions share: then it
// is the newest one.
func (w *World) hostOf(id string) int {
	n := w.Inv.Host(id)
	name, image := strings.CutPrefix(id, "image:")
	if n >= 0 || !image {
		return n
	}
	for i := range w.Inv.Hosts {
		v := w.Inv.Hosts[i].Image
		if v == nil || v.Name != name || !v.Newest {
			continue
		}
		if n < 0 || v.At.After(w.Inv.Hosts[n].Image.At) || v.At.Equal(w.Inv.Hosts[n].Image.At) && v.As == "" {
			n = i
		}
	}
	return n
}

// Place is hostOf for the server: the ID of the host that is there, or the same ID.
func (w *World) Place(id string) string {
	if n := w.hostOf(id); n >= 0 {
		return w.Inv.Hosts[n].ID
	}
	return id
}

// historyID is the ID under which the history has the fixes of a host now.
func historyID(h *triage.Host) string {
	if h.Image != nil {
		return "image:" + h.Image.Name
	}
	return h.ID
}

// HistoryID is the other ID under which the history has changes of an image. Under its own are those from the
// first days, when each tag had its own.
func (w *World) HistoryID(id string) []string {
	if n := w.Inv.Host(id); n >= 0 {
		if of := historyID(&w.Inv.Hosts[n]); of != id {
			return []string{of}
		}
	}
	return nil
}
