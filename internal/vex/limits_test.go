package vex

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
)

func TestTooLarge(t *testing.T) {
	var hosts []app.HostName
	for i := range 5000 {
		hosts = append(hosts, app.HostName{ID: fmt.Sprint(i, strings.Repeat("/", 300)), Name: "x"})
	}
	items := make([]app.Ruling, 60)
	for i := range items {
		items[i] = app.Ruling{CVE: fmt.Sprint("CVE-2026-", i), State: "Risk accepted", Hosts: hosts}
	}
	if _, err := OpenVEX(items, time.Now()); err == nil {
		t.Error("OpenVEX was written")
	}
	if _, err := CycloneDX(items, time.Now()); err == nil {
		t.Error("CycloneDX was written")
	}
	if data, err := OpenVEX(items[:1], time.Now()); err != nil || strings.Count(string(data), "urn:flawforge:host:") != 5000 {
		t.Error(err)
	}
}
