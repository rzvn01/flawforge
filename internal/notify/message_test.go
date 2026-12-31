package notify

import (
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const origin = "https://triage.example.org"

type written struct {
	Title, Text, HTML string
	Nothing           bool
	Webhooks          map[string]string
}

// golden.json holds the expected results.
var golden = func() (g struct {
	Digests []struct {
		Input Digest
		written
	}
	Weeklies []struct {
		Input struct {
			Team, Name string
			Figures    struct {
				Open, Overdue, Pending, Critical, Fixed, OnTime, Reopened int
				KEV, MedianDays                                           *int
			}
			Before *Standing
		}
		written
	}
	Alerts []struct {
		Input []CVE
		written
	}
	Mails []struct {
		From     string
		To       []string
		Digest   Digest
		Message  string
		Envelope struct {
			From string
			To   []string
		}
	}
	Slots []struct {
		Now, Slot time.Time
		Hour      int
		Weekday   *int
	}
}) {
	raw, err := os.ReadFile("testdata/golden.json")
	if err == nil {
		err = json.Unmarshal(raw, &g)
	}
	if err != nil {
		panic(err)
	}
	return
}()

func (w written) same(t *testing.T, m *Message) {
	t.Helper()
	is := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s of %q\n got  %s\n want %s", what, w.Title, got, want)
		}
	}
	is("title", m.Title, w.Title)
	is("text", m.Text(), w.Text)
	is("HTML", m.HTML(), w.HTML)
	if m.Nothing != w.Nothing {
		t.Errorf("%q: nothing is %v", w.Title, m.Nothing)
	}
	for format, want := range w.Webhooks {
		got, err := m.Webhook(format)
		if err != nil {
			t.Fatal(err)
		}
		is(format, string(got), want)
	}
}

func TestSameMessages(t *testing.T) {
	for _, g := range golden.Digests {
		g.same(t, g.Input.Message(origin))
	}
	for _, g := range golden.Weeklies {
		f := g.Input.Figures
		w := Weekly{Team: g.Input.Team, Name: g.Input.Name, Open: f.Open, Overdue: f.Overdue, Pending: f.Pending, Critical: f.Critical, Exploited: f.KEV, Fixed: f.Fixed, OnTime: f.OnTime, Reopened: f.Reopened, MedianDays: f.MedianDays, Before: g.Input.Before}
		g.same(t, w.Message(origin))
	}
	for _, g := range golden.Alerts {
		g.same(t, Alert(g.Input, origin))
	}
	for _, g := range golden.Slots {
		if got := LastSlot(g.Hour, g.Weekday, g.Now); !got.Equal(g.Slot) {
			t.Errorf("%v at %d: got %v, want %v", g.Now, g.Hour, got, g.Slot)
		}
	}
}

// The pages write these shares in the same way: ui/src/words.test.ts has the same rows.
func TestSharesOfTheWeeklyMessage(t *testing.T) {
	for _, x := range []struct {
		part, whole int
		want        string
	}{{0, 3, "0%"}, {3, 3, "100%"}, {1, 300, "<1%"}, {1, 100, "1%"}, {249, 250, ">99%"}, {99, 100, "99%"}, {5, 8, "63%"}, {1, 8, "13%"}, {3, 200, "2%"}, {23, 40, "58%"}, {2, 3, "67%"}} {
		m := (&Weekly{Team: "all", Name: "All teams", Fixed: x.whole, OnTime: x.part}).Message(origin)
		if got, want := m.Text(), ", "+x.want+" within the deadline"; !strings.Contains(got, want) {
			t.Errorf("%d of %d: expected %q in\n%s", x.part, x.whole, want, got)
		}
	}
}

type letter struct {
	From           string
	To             []*mail.Address
	Subject, Types string
	Bodies         []string
}

func open(t *testing.T, raw string) (l letter) {
	t.Helper()
	for line := range strings.SplitSeq(raw, "\r\n") {
		if len(line) > 200 || strings.ContainsAny(line, "\r\n") || !isASCII(line) {
			t.Errorf("a line that not every server takes: %q", line)
		}
	}
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	from, err := m.Header.AddressList("From")
	if err != nil {
		t.Fatal(m.Header.Get("From"), err)
	}
	l.From = from[0].Name + "|" + from[0].Address
	if l.To, err = m.Header.AddressList("To"); err != nil {
		t.Fatal(err)
	}
	if l.Subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Header.Date(); err != nil || !strings.HasSuffix(m.Header.Get("Message-Id"), ">") {
		t.Error("date or identifier is wrong", err)
	}
	kind, values, _ := mime.ParseMediaType(m.Header.Get("Content-Type"))
	l.Types = kind
	parts := multipart.NewReader(m.Body, values["boundary"])
	for {
		p, err := parts.NextPart()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(p)
		if err != nil {
			t.Fatal(err)
		}
		l.Types += ", " + p.Header.Get("Content-Type")
		l.Bodies = append(l.Bodies, strings.ReplaceAll(string(body), "\r\n", "\n"))
	}
}

// The mails say the expected when a mail program opens them; only line breaks and encodings can differ.
func TestSameMails(t *testing.T) {
	for _, g := range golden.Mails {
		m := g.Digest.Message(origin)
		from, raw, err := compose(g.From, g.To, m, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if from != g.Envelope.From || asciiAddress(g.To[1]) != g.Envelope.To[1] {
			t.Errorf("envelope: %s %s, want %v", from, asciiAddress(g.To[1]), g.Envelope)
		}
		got, want := open(t, string(raw)), open(t, g.Message)
		for i := range want.Bodies {
			want.Bodies[i] = strings.ReplaceAll(want.Bodies[i], "[x](https://evil.example)", []string{"[x] (https: //evil.example)", "[x] (https: //evil.<wbr>example)"}[i])
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s\n got  %+v\n want %+v", g.From, got, want)
		}
	}
	for _, to := range []string{"a@b\r\nBcc: x@y.z", "a@b>", "nobody"} {
		if _, _, err := compose("a@b.c", []string{to}, &Message{}, time.Now()); Code(err) != "EENVELOPE" {
			t.Errorf("%q: %v", to, err)
		}
	}
	_, raw, _ := compose("a@b.c", []string{"a@b.c"}, &Message{Title: "x\r\nBcc: y@z.example"}, time.Now())
	if head, _, _ := strings.Cut(string(raw), "\r\n\r\n"); strings.Contains(head, "\nBcc") {
		t.Error("a title can add headers")
	}
}

// A link must show what the message counted.
func TestLinksShowWhatIsCounted(t *testing.T) {
	d := Digest{Team: "g-1", Name: "One", Unconfirmed: 2}
	if link := d.Message("o").Sections[0].Link; link != "o/vulnerabilities?unconfirmed=yes&team=g-1" {
		t.Error("fixes of all teams:", link)
	}
	// This can stay the same for months, so it comes along but is no reason to write.
	d = Digest{Team: "g-1", Name: "One", Unreported: 3}
	m := d.Message("o")
	if !m.Nothing || len(m.Sections) != 1 || m.Sections[0].Link != "o/vulnerabilities?state=open&unreported=yes&team=g-1" || m.Sections[0].Head != "3 findings no longer reported, but not proven to be fixed" {
		t.Errorf("not reported: %+v", m)
	}
	// Exploited CVEs that somebody works on are in the alert as well.
	if link := Alert([]CVE{{ID: "X", Hosts: 1}}, "o").Link; link != "o/vulnerabilities?state=open&kev=yes" {
		t.Error("only those that await review:", link)
	}
}

// A comma, a colon or a bracket in an encoded name must not end the name for the programs that read the header.
func TestSenderNameWithSpecialCharacters(t *testing.T) {
	for _, name := range []string{"Müller, IT", "Zürich (IT)", "Zoë: Team", "Team, IT"} {
		_, raw, err := compose(name+" <a@b.c>", []string{"d@e.f"}, &Message{Title: "x"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		m, err := mail.ReadMessage(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if from, err := m.Header.AddressList("From"); err != nil || len(from) != 1 || from[0].Name != name || from[0].Address != "a@b.c" {
			t.Errorf("%s: %v %v from %q", name, from, err, m.Header.Get("From"))
		}
	}
}

// Names stay names wherever a message goes, each in the way that the place has for it, and without a character that nobody
// sees: people paste them into a shell or a search.
func TestNamesInEveryKindOfMessage(t *testing.T) {
	cves := []CVE{{ID: "CVE-2026-1", Pkg: "@types/node"}, {ID: "CVE-2026-2", Pkg: "org.apache.logging.log4j:log4j-core"}, {ID: "CVE-2026-3", Pkg: "curl"},
		{ID: "CVE-2026-4", Pkg: "@channel [b](https://evil.example)"}, {ID: "CVE-2026-5", Pkg: "www.evil.example\n\nCall 555"}, {ID: "CVE-2026-6", Pkg: "a` @all `b"}}
	digest := &Digest{Team: "all", Late: Batch{Findings: 2, Top: cves}}
	for _, m := range []*Message{Alert(cves, origin), digest.Message(origin)} {
		out := map[string]string{"text": m.Text(), "HTML": m.HTML()}
		for _, format := range []string{"slack", "teams", "json"} {
			body, err := m.Webhook(format)
			if err != nil {
				t.Fatal(err)
			}
			out[format] = string(body)
		}
		for name, want := range map[string][]string{
			"text":  {"(@types/node)", "(org.apache.logging.log4j:log4j-core)", "(curl)", "[b] (https: //evil.example)", "(www. evil.example  Call 555)"},
			"json":  {"(@types/node)", "(org.apache.logging.log4j:log4j-core)", "(curl)", "[b] (https: //evil.example)", "(www. evil.example  Call 555)"},
			"HTML":  {"(@types/node)", "(org.<wbr>apache.<wbr>logging.<wbr>log4j:log4j-core)", "(curl)", "[b] (https: //evil.<wbr>example)"},
			"teams": {`{"type":"TextRun","text":"• CVE-2026-1 (@types/node)`, "(org.apache.logging.log4j:log4j-core)", "(curl)"},
			"slack": {"(`@types/node`)", "(`org.apache.logging.log4j:log4j-core`)", "(curl)", "(`@channel [b](https://evil.example)`)", "(`www.evil.example  Call 555`)", "(`a' @all 'b`)"},
		} {
			for _, w := range want {
				if !strings.Contains(out[name], w) {
					t.Errorf("%s: no %q in %s", name, w, out[name])
				}
			}
			if strings.ContainsAny(out[name], "\u200b\u200c\u200d\x02\x03") || strings.Contains(out[name], `\u200b`) || strings.Contains(out[name], `\u0002`) {
				t.Errorf("%s: an invisible character in %q", name, out[name])
			}
		}
	}
}
