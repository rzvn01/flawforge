package server

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// While somebody else changes the reports, only one file that was read waits for that in memory.
func TestOneReadFileWaits(t *testing.T) {
	s := withoutWazuh(t, nil)
	s.changing <- struct{}{} // the lock of the reports
	file := func(n int) string {
		return fmt.Sprintf(`{"ArtifactName":"web:%d","ArtifactType":"container_image","Results":[{"Target":"t","Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"p","Severity":"HIGH"}]}]}`, n)
	}
	var all sync.WaitGroup
	send := func(n int) {
		all.Go(func() {
			if w := (&person{t: t}).send(s, http.MethodPost, "/api/v1/reports", "application/octet-stream", []byte(file(n))); w.Code != 200 || !strings.Contains(w.Body.String(), fmt.Sprint("web:", n)) {
				t.Error(w.Code, w.Body)
			}
		})
	}
	send(1)
	eventually(t, "the first one is read", func() bool { return len(s.parsing) == 1 })
	time.Sleep(200 * time.Millisecond) // it is a small file
	if len(s.parsing) != 1 {
		t.Error("another file could be read while the first one waits")
	}
	send(2)
	<-s.changing
	all.Wait()
	if s.asset("web:1") == nil || s.asset("web:2") == nil || len(s.parsing) != 0 {
		t.Error("not everything was taken over")
	}
}
