package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
)

const (
	// Requests get this long to finish. The orchestrator kills the process soon after.
	stopTime = 25 * time.Second

	mostHeader = 16 << 10
)

// Run is the whole program: it starts everything, serves until the context ends, and returns the exit code. The cause of
// the context names the signal.
func Run(ctx context.Context, env func(string) string, out io.Writer) int {
	slog.SetDefault(newLogger(out))
	c, problems := config.Load(env)
	if len(problems) > 0 {
		fatal("Invalid configuration", "problems", problems)
		return 1
	}
	s, err := New(ctx, c)
	if ctx.Err() != nil {
		return 0 // stopped before anything was served
	}
	if err != nil {
		if e, ok := errors.AsType[*stepError](err); ok {
			fatal(e.step+" failed at start-up", failure(e.err)...)
		} else {
			fatal("Start-up failed", failure(err)...)
		}
		return 1
	}
	return s.serve(ctx)
}

// limitHeap keeps the public demo small. The databases of the visitors are outside of the heap, so the limit of the
// container alone would be too high for it.
func limitHeap() {
	const most = 170 << 20
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(min(most, debug.SetMemoryLimit(-1)))
}

// mostSending is how long an answer may take on its way.
const mostSending = 12 * time.Minute

// patientServer waits for slow clients, but not forever: one that never reads its answer would keep the connection and
// the memory of the answer. A test message can take five minutes, and so can an upload.
func patientServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: time.Minute, ReadTimeout: 5 * time.Minute, WriteTimeout: mostSending, IdleTimeout: 75 * time.Second, MaxHeaderBytes: mostHeader,
		ErrorLog: slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)}
}

// serve answers requests until the context ends.
func (s *Server) serve(ctx context.Context) int {
	host := "127.0.0.1" // the demo has no sign-in
	if s.cfg.Live || s.public != nil && strings.HasPrefix(s.origin, "https://") {
		host = "0.0.0.0"
	}
	broken := make(chan error, 2)
	open := func(port int, handler http.Handler) *http.Server {
		server := patientServer(handler)
		listener, err := net.Listen("tcp4", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			broken <- err
			return server
		}
		if s.public != nil {
			// Anybody can be slow on purpose.
			server.ReadHeaderTimeout, server.ReadTimeout, server.WriteTimeout = 10*time.Second, 20*time.Second, time.Minute
			listener = &crowd{listener, make(chan struct{}, mostConnection)}
		}
		go func() {
			if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
				broken <- err
			}
		}()
		return server
	}
	pages, figures := open(s.cfg.Port, s), &http.Server{}
	if len(broken) > 0 {
		fatal("Cannot listen on port "+strconv.Itoa(s.cfg.Port), failure(<-broken)...)
		return 1
	}
	if s.cfg.MetricsPort > 0 {
		figures = open(s.cfg.MetricsPort, http.HandlerFunc(s.serveMetrics))
		if len(broken) > 0 {
			fatal("Cannot listen on metrics port "+strconv.Itoa(s.cfg.MetricsPort), failure(<-broken)...)
			return 1
		}
	}
	mode := "demo"
	if s.public != nil {
		mode = "public demo"
		limitHeap()
	}
	if s.cfg.Live {
		mode = "live"
	}
	slog.Info("FlawForge "+mode+" "+s.origin, "version", s.version)
	s.Start()

	select {
	case err := <-broken:
		fatal("Unhandled error", failure(err)...)
		return 1
	case <-ctx.Done():
	}
	slog.Info("Stopping", "signal", context.Cause(ctx).Error())
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		s.draining.Store(true)
		s.stop() // a read that is running ends and gives its lock back
		figures.Close()
		pages.Shutdown(context.Background())
		s.Close()
	}()
	select {
	case <-finished:
		slog.Info("Stopped")
		return 0
	case <-time.After(stopTime):
		slog.Warn("Requests still open after 25 s; stopping anyway")
		return 1
	}
}

// Close ends the regular work, waits for messages on their way, and closes the database.
func (s *Server) Close() {
	s.stop()
	s.jobs.Wait()
	if s.public != nil {
		s.public.close()
		return
	}
	if err := s.db.Close(); err != nil {
		slog.Warn("Closing the database failed", failure(err)...)
	}
}
