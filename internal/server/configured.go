package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// What the environment or the chart says leaves no date when it changes, and yet it moves numbers. So each start compares
// it with what the last one found and notes the difference.

const (
	configuredBlob  = "configured"
	mostConfigured  = 50
	mostConfigLines = 200
)

// configuredNow collects what moves a number. No address and no password is in it.
func configuredNow(c *config.Config, base config.Settings) app.Configured {
	base.Appearance = config.Appearance{} // it moves no number
	out := app.Configured{Settings: base, Others: map[string][]string{
		"FIX_VERIFY_DAYS":   {strconv.Itoa(c.FixVerifyDays) + " days"},
		"FIX_CONFIRM_HOURS": {strconv.FormatFloat(c.FixConfirm.Hours(), 'f', -1, 64) + " hours"},
	}}
	list := func(name string, lines []string) {
		if len(lines) > mostConfigLines {
			sum := sha256.Sum256(fmt.Append(nil, lines))
			lines = []string{fmt.Sprintf("%d lines (%x)", len(lines), sum[:4])}
		}
		if len(lines) > 0 {
			out.Others[name] = lines
		}
	}
	var lines []string
	for _, g := range c.HostGroups {
		lines = append(lines, g.Match+" = "+g.Group)
	}
	list("HOST_GROUPS", lines)
	lines = nil
	for _, name := range slices.Sorted(maps.Keys(c.AssetGroups)) {
		lines = append(lines, name+" = "+c.AssetGroups[name])
	}
	list("ASSET_GROUPS", lines)
	for _, e := range c.Connections.List {
		list("Connection "+e.Name(), e.Public())
	}
	return out
}

// settleConfiguration notes what is configured now, when it is something else than at the last start. Of several
// replicas that start together only one writes it.
func (s *Server) settleConfiguration(ctx context.Context) error {
	now := configuredNow(s.cfg, s.base)
	// look tells whether what is stored ends with what is configured now.
	look := func() (done bool, err error) {
		var known []app.Configured
		if _, err := s.db.LoadBlob(ctx, configuredBlob, &known); err != nil {
			return false, err
		}
		for i := range known {
			if known[i].Settings.ScanDays == 0 { // of a version that did not have this
				known[i].Settings.ScanDays = config.Standard().ScanDays
			}
			if x := &known[i].Settings; x.Support == nil { // of a version that did not have this
				x.SupportMonths, x.Support = config.Standard().SupportMonths, config.Standard().Support
			}
		}
		if len(known) > 0 && same(known[len(known)-1], now) {
			s.configured = known
			return true, nil
		}
		if now.At = ""; len(known) > 0 {
			now.At = store.Stamp(time.Now())
		}
		s.configured = append(known, now)
		s.configured = s.configured[max(0, len(s.configured)-mostConfigured):]
		return false, nil
	}
	if done, err := look(); done || err != nil {
		return err
	}
	claim, err := s.db.ClaimBlob(ctx, configuredBlob, time.Minute, time.Time{})
	if err != nil || claim == nil {
		return err // another replica writes the same just now
	}
	// It may have done so between the look and the claim.
	done, err := look()
	if err == nil && !done {
		err = s.db.SaveBlob(ctx, configuredBlob, s.configured)
	}
	return errors.Join(err, s.db.ReleaseBlob(ctx, claim))
}

func same(a, b app.Configured) bool {
	plain := func(x app.Configured) (v any) {
		x.At = ""
		data, err := json.Marshal(x)
		if err == nil {
			err = json.Unmarshal(data, &v)
		}
		if err != nil {
			return x // the values as they are
		}
		return
	}
	return reflect.DeepEqual(plain(a), plain(b))
}
