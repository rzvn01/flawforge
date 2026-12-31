package server

import (
	"cmp"
	"log/slog"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/notify"
)

func (s *Server) hasMail() bool { return s.guest != nil || s.channels.HasMail() }

// uploadFeeds takes the lists of exploited CVEs as files, for a server without a way to the internet.
func (s *Server) uploadFeeds(c *call) (any, error) {
	data, err := s.upload(c)
	if err != nil {
		return nil, err
	}
	parts, err := func() ([]*feeds.Part, error) {
		select {
		case s.parsing <- struct{}{}: // one large file at a time, as for reports
			defer func() { <-s.parsing }()
		case <-time.After(reportWait):
			return nil, errTooManyReports
		}
		parts, err := feeds.ReadUpload(data, "uploaded by "+c.user.Name)
		if err != nil {
			return nil, errorf(bad, "%s", err.Error())
		}
		return parts, nil
	}()
	if err != nil {
		return nil, err
	}
	if err := s.auth.Still(c.ctx(), c.user); err != nil {
		return nil, err
	}
	if s.cfg.Live { // what another replica took a moment ago counts too
		if err := s.beforeChange(c.ctx()); err != nil {
			return nil, err
		}
		s.loadUploads(c.ctx())
	}
	current, loaded := s.currentFeeds(), []loadedFeed{}
	for _, p := range parts {
		title, used := "KEV catalog", current.KEV
		if p.Kind == "epss" {
			title, used = "EPSS file", current.EPSS
		} else if p.Kind == "eukev" {
			title, used = "EU list", current.EU
		}
		if !p.Replaces(used) {
			return nil, errorf(conflict, "The loaded %s (%s) is newer than this file (%s)", title, used.Date, p.Date)
		}
		loaded = append(loaded, loadedFeed{p.Kind, p.Len(), p.Date})
	}
	if err := s.beforeChange(c.ctx()); err != nil {
		return nil, err
	}
	for _, p := range parts {
		if _, err := s.db.ClaimBlob(c.ctx(), uploadedFeed+p.Kind, 0, time.Now()); err != nil {
			return nil, err
		}
		if err := s.db.SaveBlob(c.ctx(), uploadedFeed+p.Kind, p); err != nil {
			return nil, err
		}
	}
	if err := s.recordUpload(c, uploads); err != nil {
		return nil, err
	}
	s.useFeeds(parts, current.Notes...)
	report("What left the decisions for many findings could not be noted", s.keepBack(c.ctx())) // the read loop tries again
	s.note(c, "Exploit data uploaded", "loaded", loaded)
	return loadedFeeds{loaded}, nil
}

// recordUpload adds the upload to the history of the settings: it shows who did it, and other replicas notice it there.
func (s *Server) recordUpload(c *call, what string) (err error) {
	for range 3 { // somebody may save settings at the same time
		if s.cfg.Live {
			if err = s.db.Sync(c.ctx()); err != nil {
				return err
			}
		}
		saves := s.db.Settings()
		if err = s.db.SaveSettings(c.ctx(), settingsEntry(c, saves.Last.Values, []string{what}), saves.N); err == nil {
			return nil
		}
	}
	return err
}

// testMessage sends the digest, the weekly or the monthly report to one address, to see what it looks like.
func (s *Server) testMessage(c *call) (any, error) {
	in := c.in.(*testMessage)
	if !s.hasMail() {
		return nil, errorf(conflict, "Set SMTP_URL and SMTP_FROM to send e-mail")
	}
	if !config.Address(in.Email) {
		return nil, errorf(bad, "Enter one e-mail address")
	}
	if _, known := c.Settings.Owners[in.Team]; !known && in.Team != "none" {
		in.Team = "all"
	}
	var m *notify.Message
	switch in.Kind {
	default:
		return nil, errorf(bad, "kind is digest, weekly or monthly")
	case "weekly":
		var err error
		if m, err = s.weekly(c.ctx(), c.state, in.Team); err != nil {
			return nil, err
		}
	case "monthly":
		var err error
		if m, err = s.monthly(c.ctx(), c.state, in.Team); err != nil {
			return nil, err
		}
	case "", "digest":
		days := c.Settings.Notify.DueDays
		told, err := s.told(c.ctx())
		if err != nil {
			return nil, err
		}
		at := time.Now()
		if m, err = s.daily(c.ctx(), c.state, in.Team, days, at, told, c.Attention(days, at, told)); err != nil {
			return nil, err
		}
	}
	if m == nil {
		return nil, errorf(missing, "This team has no figures yet")
	}
	if s.guest != nil {
		return sentMessage{optional(m.Text())}, nil // instead of sending it
	}
	if _, err := s.channels.Mail(c.ctx(), []string{in.Email}, m); err != nil {
		slog.Error("Notification failed", append([]any{"reqId", c.id, "kind", "test"}, failure(err)...)...)
		return nil, errorf(badGateway, "The mail server did not accept the message (%s). The server log has the details.", cmp.Or(notify.Code(err), "error"))
	}
	s.note(c, "Test notification sent")
	return sentMessage{}, nil
}
