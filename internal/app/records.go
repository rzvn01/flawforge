package app

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
)

var recorded = map[string]string{
	store.CommentDeleted: "Comment deleted", store.TokenCreated: "API token created", store.TokenConfirmed: "API token confirmed", store.TokenDeleted: "API token deleted",
	store.AccountCreated: "Account created", store.AccountChanged: "Account changed", store.AccountDeleted: "Account deleted", store.PasswordReset: "Password reset",
	store.TokenStopped: "API token stopped", store.TokenWorks: "API token works again", store.RoleChanged: "Role changed", store.HostMoved: "Host changed its team",
	store.FirstSignIn: "First single sign-on", store.AssetRemoved: "Asset removed", store.SentAsComplete: "Report sent as complete", store.ConnectionRemoved: "Connection removed", store.DeskRemoved: "Ticket system removed",
	store.FindingTaken: "Taken", store.FindingGivenBack: "Given back",
	store.ExceptionAsked: "Exception requested", store.ExceptionRefused: "Request for an exception declined", store.ExceptionDecided: "Decided after a request for an exception",
	store.SeverityRated: "Rated higher", store.RatingWithdrawn: "Rating taken back",
	store.CheckAccepted: "Insecure setting accepted", store.CheckReturned: "Insecure setting to be corrected again",
}

// openRecords are the kinds that everybody may see, because the pages show the same.
var openRecords = []string{store.CommentDeleted, store.FindingTaken, store.FindingGivenBack, store.SeverityRated, store.RatingWithdrawn, store.CheckAccepted, store.CheckReturned}

// AuditEnd are the last lines of the audit trail in a file: what it leaves out for this person, and where it comes from.
func AuditEnd(now time.Time, version string, u *User, settings, records, reports int) (out [][]string) {
	line := func(what, note string) {
		row := make([]string, auditColumns)
		row[0], row[1], row[2], row[3], row[10] = now.UTC().Format(timeText), what, cmp.Or(u.Name, u.Actor), u.Actor, note
		out = append(out, row)
	}
	if settings+records > 0 {
		line("Left out", fmt.Sprintf("Changes of the settings: %d. Of accounts, API tokens, assets, connections, ticket systems and reports sent as complete: %d. The file of an administrator has them", settings, records))
	}
	if reports > 0 {
		line("Left out", fmt.Sprintf("Reports that opened or closed findings: the %d oldest. The page of each host has its own", reports))
	}
	line("Exported", "FlawForge "+version+". All times are in UTC")
	return out
}

// RecordEntries makes lines of the audit trail from what people did. Everybody may see that a comment was deleted, like
// the comment before, and who takes care of what, and only administrators the rest.
func RecordEntries(all []store.Record, admin bool) (out []AuditEntry) {
	for _, r := range all {
		note := r.Note
		if r.Kind == store.CommentDeleted {
			note = "Written by " + cmp.Or(r.OfName, r.Of) + " at " + r.Written
		} else if !admin && !slices.Contains(openRecords, r.Kind) {
			continue
		}
		out = append(out, AuditEntry{r.At, cmp.Or(recorded[r.Kind], r.Kind), cmp.Or(r.Name, r.Actor), r.Actor, r.CVE, "", r.Subject, "", "", "", note, "", "", "", "", r.ID})
	}
	return out
}

// MostTaken is how many reports the audit trail names. A cluster with many images can have hundreds a day.
const MostTaken = 50000

// TakenEntries makes lines of the audit trail from the reports that opened or closed something. Everybody may see them,
// like the findings.
func TakenEntries(all []store.Taken) (out []AuditEntry) {
	for _, r := range all {
		note := fmt.Sprintf("%s: %d new, %d gone from its reports", r.Scanner, r.New, r.Gone)
		if r.Left > 0 {
			note += fmt.Sprintf(", %d of them without proof of a fix", r.Left)
		}
		switch r.Why {
		case store.NotListed:
			note += ", because it is no longer listed"
		case store.LeftOut:
			note += ", because the settings of the connection leave it out now"
		case store.Renamed:
			note += ", because it had a wrong name and is there with the right one now"
		}
		out = append(out, AuditEntry{r.At, "Report changed findings", cmp.Or(r.Name, r.Actor), r.Actor, "", "", r.Asset, "", "", "", note, "", "", "", "", r.ID})
	}
	return out
}
