package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
)

func TestOnceAMonth(t *testing.T) {
	box := &outbox{}
	r := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, MonthDay: 3, Recipients: recipients("a", "b", "c")}, Digest: nothing,
		Monthly: func(_ context.Context, team string) (*Message, error) {
			if team == "c" {
				return nil, nil // it has no hosts
			}
			return &Message{Title: "month " + team}, nil
		}}
	r.Plan.Recipients, r.Plan.MonthlyTo = append(recipients("a"), recipients("c")...), recipients("b")
	round := func(time string) []string {
		t.Helper()
		r.Now = at(time)
		r.run(t)
		return box.take()
	}
	same(t, "switched on after the day", round("2026-12-10T12:00:00Z"))
	same(t, "before the day", round("2027-01-03T05:55:00Z"))
	same(t, "on the day", round("2027-01-03T06:05:00Z"), "a month a", "b month b")
	same(t, "once", round("2027-01-03T06:20:00Z"))
	r.Plan.MonthDay = 15
	same(t, "another day of the same month", round("2027-01-15T06:20:00Z"))
	r.Plan.MonthDay = 3
	box.broken = true
	same(t, "no mail server", round("2027-02-03T06:05:00Z"))
	box.broken = false
	same(t, "it comes days later", round("2027-02-07T06:05:00Z"), "a month a", "b month b")
	same(t, "but not weeks later", round("2027-03-20T06:05:00Z"))
	same(t, "the next one", round("2027-04-03T06:05:00Z"), "a month a", "b month b")
	r.Plan.MonthDay = 0
	same(t, "off", round("2027-05-03T06:05:00Z"))

	other := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, MonthDay: 3, Recipients: recipients("a")}, Digest: nothing, Monthly: r.Monthly, Now: at("2027-01-03T09:00:00Z")}
	other.run(t)
	same(t, "switched on this very day", box.take(), "a month a")
}

// A team whose mail failed gets another try, and nobody else gets the report twice.
func TestTheMonthlyReportOfOneTeamFails(t *testing.T) {
	box, broken := &outbox{}, true
	r := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, MonthDay: 3, Recipients: recipients("a"), MonthlyTo: recipients("b")}, Digest: nothing,
		Monthly: func(_ context.Context, team string) (*Message, error) {
			if team == "a" && broken {
				return nil, errors.New("down")
			}
			return &Message{Title: "month " + team}, nil
		}}
	round := func(time string) []string {
		t.Helper()
		r.Now = at(time)
		r.run(t)
		return box.take()
	}
	same(t, "one of two", round("2027-01-03T06:05:00Z"), "b month b")
	same(t, "too early for the next try", round("2027-01-03T06:20:00Z"))
	same(t, "still broken", round("2027-01-03T07:20:00Z"))
	broken = false
	same(t, "the next try", round("2027-01-03T08:25:00Z"), "a month a")
	same(t, "and no more", round("2027-01-03T10:25:00Z"))
}

// A file that is too large for a mail server does not keep the report away.
func TestAFileThatIsTooLarge(t *testing.T) {
	r := report()
	r.Files[0].Content = make([]byte, largestFiles+1)
	m := r.Message("https://flawforge.example.org")
	if len(m.Files) != 0 || !strings.Contains(m.Text(), "too large for a mail") || !strings.Contains(m.Text(), "Open findings: 1,000") {
		t.Error(len(m.Files), m.Text())
	}
	if m = report().Message(""); len(m.Files) != 1 || strings.Contains(m.Text(), "too large") {
		t.Error(len(m.Files), m.Text())
	}
}

func report() *Monthly {
	return &Monthly{Name: "All teams", Month: "November 2026", Link: "/reports/summary?period=dates", Sentence: "Critical findings fell by 40 (8%) in November 2026, mostly because openssl was updated.", Why: "Fewer: 120 fixed.",
		Sources: []string{"Office (Greenbone) cannot be read."}, ThenDay: "2026-10-31", NowDay: "2026-11-30", Today: "2026-12-01", FixedAll: "120 findings", NewAll: "80 findings",
		Figures: []Figure{{"Open findings", "1,000", "960", "-40"}, {"Past due", "–", "12", ""}}, Levels: []Figure{{"Critical", "480", "440", "-40"}},
		Fixed: []Cause{{Pkg: "openssl", Places: "12 hosts", Critical: "20", Findings: "60"}}, Steps: []Cause{{Pkg: "Log4j Core", Version: "2.17.1", Places: "63 hosts", Critical: "104", Findings: "252"}},
		Deadlines: []string{"Fixed within the deadline: 80%"}, Risks: []Risk{{CVE: "CVE-2026-1", Pkg: `<b>evil.example.org`, Severity: "High", Hosts: "3", Until: "2027-01-31", Exploited: true}}, RiskCount: "4",
		Work: "Updates can remove 900 of 960 open findings (94%). No update removes the other 60.", Files: []File{{"vulnerability-report-2026-11.csv", "text/csv", []byte("\ufeffPart,Name\r\n" + strings.Repeat("Figures,Öffnung\r\n", 50))}}}
}

func TestMonthlyReportAsMail(t *testing.T) {
	m := report().Message("https://flawforge.example.org")
	_, raw, err := compose("FlawForge <a@example.org>", []string{"b@example.org"}, m, at("2026-12-01T06:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(raw), "\r\n") {
		if len(line) > 998 {
			t.Errorf("a line of %d characters", len(line))
		}
	}
	got, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	read := func(header string, body io.Reader) *multipart.Reader {
		_, params, err := mime.ParseMediaType(header)
		if err != nil {
			t.Fatal(err)
		}
		return multipart.NewReader(body, params["boundary"])
	}
	if !strings.HasPrefix(got.Header.Get("Content-Type"), "multipart/mixed") {
		t.Fatal(got.Header)
	}
	outer := read(got.Header.Get("Content-Type"), got.Body)
	first, err := outer.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	inner, texts := read(first.Header.Get("Content-Type"), first), []string{}
	for {
		p, err := inner.NextPart() // it decodes quoted-printable
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		text, _ := io.ReadAll(p)
		texts = append(texts, string(text))
	}
	if len(texts) != 2 || texts[0] != strings.ReplaceAll(m.Text(), "\n", "\r\n") && texts[0] != m.Text() || !strings.Contains(texts[1], "<table") {
		t.Errorf("%q", texts)
	}
	file, err := outer.NextPart()
	if err != nil || file.FileName() != "vulnerability-report-2026-11.csv" {
		t.Fatal(err, file)
	}
	content, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, file))
	if err != nil || !bytes.Equal(content, m.Files[0].Content) {
		t.Errorf("%v: %d bytes", err, len(content))
	}
	if _, err = outer.NextPart(); err != io.EOF {
		t.Error("more parts")
	}
}

func TestMonthlyReportSaysTheSameEverywhere(t *testing.T) {
	m := report().Message("https://flawforge.example.org")
	if m.Title != "All teams: vulnerability report for November 2026" {
		t.Error(m.Title)
	}
	html := m.HTML()
	for _, part := range []string{">Open findings</td>", ">31 Oct 2026</th>", ">-40</td>", "&lt;b&gt;evil.<wbr>example", ", known exploited</td>", "And 4 more", "Log4j Core", "as of 1 Dec 2026", "Updates can remove 900"} {
		if !strings.Contains(html, part) {
			t.Errorf("%s is missing in %s", part, html)
		}
	}
	if strings.Contains(html, "<b>evil") || strings.ContainsAny(html, nameBegins+nameEnds) {
		t.Error(html)
	}
	for _, format := range []string{"slack", "teams", "json"} {
		raw, err := m.Webhook(format)
		if err != nil || !strings.Contains(string(raw), "Critical: 480 on 31 Oct 2026, 440 on 30 Nov 2026, change -40") || strings.Contains(string(raw), "vulnerability-report") || strings.Contains(string(raw), `\u0002`) {
			t.Errorf("%s: %v %s", format, err, raw)
		}
	}
	if text := m.Text(); !strings.Contains(text, "  - Open findings: 1,000 on 31 Oct 2026, 960 on 30 Nov 2026, change -40\n") || !strings.Contains(text, "  - Log4j Core: to at least 2.17.1, on 63 hosts, critical 104, findings 252\n") {
		t.Error(text)
	}
}
