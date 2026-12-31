package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/siem"
)

// sendEvents starts to send every change to the SIEM of EVENTS, when one is set.
func (s *Server) sendEvents() {
	e := s.cfg.Events
	if e.URL == "" {
		return
	}
	client, err := connect.Guarded(e.URL, s.roots)
	if err != nil {
		slog.Error("Events cannot be sent to the SIEM", failure(err)...)
		return
	}
	sender := &siem.Sender{
		Store: s.db, Names: e.Names, Log: func(message string, args ...any) { slog.Warn(message, args...) },
		Target: &siem.Target{URL: e.URL, Format: e.Format, Token: e.Token, Client: client},
		Rules: func(ctx context.Context) ([]app.RuleChange, error) {
			conf := s.configured
			if conf == nil {
				conf = []app.Configured{{Settings: s.base}}
			}
			return app.RuleWords(ctx, conf, s.db)
		},
	}
	s.every(time.Minute, time.Minute, func(ctx context.Context) { report("Events for the SIEM failed", sender.Round(ctx)) })
}

// eventsState is what the page says about the SIEM. It never has the address or the token.
type eventsState struct {
	Sent    string `json:"sent,omitempty" about:"When the SIEM last took something."`
	Problem string `json:"problem,omitempty" about:"Why the last try did not work."`
	LeftOut int    `json:"leftOut,omitempty" about:"Events that waited longer than 7 days and were not sent."`
}

func (s *Server) eventsState(ctx context.Context) *eventsState {
	if s.cfg.Events.URL == "" {
		return nil
	}
	st, err := (&siem.Sender{Store: s.db}).State(ctx)
	if err != nil {
		report("Reading how events are sent failed", err)
		return &eventsState{Problem: "How the sending goes is not known: it could not be read."}
	}
	out := &eventsState{Problem: st.Problem, LeftOut: st.Dropped}
	if !st.Sent.IsZero() {
		out.Sent = st.Sent.UTC().Format(time.RFC3339)
	}
	return out
}
