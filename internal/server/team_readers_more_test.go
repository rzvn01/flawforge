package server

import (
	"context"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/scan"
)

// An administrator without tokens loses the role and signs in again elsewhere. The earlier session makes no token.
func TestAnEarlierSessionMakesNoToken(t *testing.T) {
	s, _ := twoTeams(t, true)
	db := accounts{s.db}
	kim := &auth.User{Actor: "oid-kim", Name: "Kim", Admin: true, Edit: true}
	ok(t, db.SignedInAs(t.Context(), kim, "admin"))
	ok(t, db.SignedInAs(t.Context(), kim, auth.TeamReader))
	role, err := s.db.RoleOf(t.Context(), kim.Actor)
	ok(t, err)
	equal(t, "kept for somebody without a token", role, auth.TeamReader)
	ok(t, db.SignedInAs(t.Context(), kim, "admin"))
	role, err = s.db.RoleOf(t.Context(), kim.Actor)
	ok(t, err)
	equal(t, "forgotten for an administrator without a token", role, "")
}

// cutList is a scanner that sends a part of its list only, without the hosts that are asked about.
type cutList struct{ scan.Scanner }

func (cutList) Detail(context.Context, string) (*scan.Detail, error) {
	return &scan.Detail{Hosts: map[string][]scan.Installed{}, Truncated: true}, nil
}

// A file says that a version is not known, where the list of the scanner is cut, and has no empty cell.
func TestCutListIsNotKnownInTheFile(t *testing.T) {
	s, by := twoTeams(t, true)
	s.scanner = cutList{s.scanner}
	text := by["tom"].send(s, "GET", v1+"/exports/vulnerability-hosts.csv?cve=CVE-1", "", nil).Body.String()
	if !strings.Contains(text, notKnown) {
		t.Error(text)
	}
}
