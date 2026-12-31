package server

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Twenty teams look at FlawForge in turn: what a page takes when their parts are kept, and when they are made anew each
// time because there are too many. Run with PARTS=1.
func TestMeasureTwentyTeams(t *testing.T) {
	if os.Getenv("PARTS") == "" {
		t.Skip("PARTS is not set")
	}
	s, _ := twoTeams(t, true)
	inv := scan.SizedFleet(time.Now(), 1500, 38832, 2900000)
	settings := config.Standard()
	settings.Owners = map[string]string{}
	for n := range inv.Hosts {
		inv.Hosts[n].Group = fmt.Sprint("team-", n%20)
	}
	for k := range 20 {
		id := fmt.Sprint("team-", k)
		settings.Owners[id], settings.HostOwners = id, append(settings.HostOwners, triage.TeamRule{Match: id, Team: id})
	}
	whole := *s.fresh()
	whole.World = app.NewWorld(inv, nil, &settings, nil, nil, 7, 7, time.Now)
	for _, most := range []int{8, mostParts} {
		s.parts = parts{most: most}
		var took [3]time.Duration
		for round := range took {
			for k := range 20 {
				began := time.Now()
				x, err := s.parts.of(t.Context(), s, &whole, []string{fmt.Sprint("team-", k)})
				ok(t, err)
				_, err = x.List(url.Values{}, &app.User{}, false)
				ok(t, err)
				took[round] += time.Since(began)
			}
		}
		size := 0
		for _, x := range s.parts.all {
			size += x.bytes
		}
		t.Logf("at most %d: %d are kept, about %d MB. A page took %v, then %v, then %v", most, len(s.parts.all), size>>20, took[0]/20, took[1]/20, took[2]/20)
	}
}
