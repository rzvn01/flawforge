// flawforge serves the FlawForge web app. All settings are environment variables; package config reads them.
package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"syscall"

	"github.com/rzvn01/flawforge/internal/assistant"
	"github.com/rzvn01/flawforge/internal/server"
)

func main() {
	// It runs on the computer of a person and is no server: the signals keep their usual meaning, to end it.
	if len(os.Args) > 1 && os.Args[1] == "assistant" {
		os.Exit(assistant.Run(context.Background(), os.Args[2:], server.Version, os.Getenv, os.Stdin, os.Stdout, os.Stderr))
	}
	if code, ran := helper(os.Args[1:], os.Getenv, os.Stderr); ran {
		os.Exit(code)
	}
	limitMemory()
	ctx, stop := context.WithCancelCause(context.Background())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		name := "SIGTERM"
		if <-signals == syscall.SIGINT {
			name = "SIGINT"
		}
		stop(errors.New(name))
	}()
	os.Exit(server.Run(ctx, os.Getenv, os.Stdout))
}

// limitMemory tells the garbage collector about the memory limit of the container. Without it, a large read could go
// over the limit although much of the memory is free to be used again. GOMEMLIMIT goes first.
func limitMemory() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	text, err := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err != nil {
		return
	}
	if limit, err := strconv.ParseInt(string(bytes.TrimSpace(text)), 10, 64); err == nil {
		debug.SetMemoryLimit(limit / 100 * 85)
	}
}
