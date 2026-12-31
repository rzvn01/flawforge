package connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// greenboneKind asks gvmd, the manager of Greenbone, with its protocol GMP: XML over TLS or a socket, as described at
// https://docs.greenbone.net/API/GMP/gmp-22.7.html. What that leaves open was tried on gvmd 26.48.
var greenboneKind = &Kind{
	ID: "greenbone", Title: "Greenbone", Scanner: "greenbone", Assets: []string{"host", "image"}, About: "Reads the last finished report of every scan task in Greenbone (OpenVAS).",
	Every: time.Hour, Schemes: []string{"tls"}, OperatorSchemes: []string{"unix"},
	Address: Field{Label: "Address of gvmd", Example: "greenbone.example.org:9390", Hint: "The manager, not the web page. It has to listen for GMP over TLS, usually on port 9390."},
	User:    Field{Label: "User", Needed: true, Hint: "One of its own with the role Observer, added as observer to the tasks it may see."},
	Secret:  Field{Label: "Password", Needed: true},
	Options: []Field{
		{ID: "uncertain", Label: "Also uncertain results", Type: "switch", Hides: true, Hint: "Those with a quality of detection below 70 %. Greenbone leaves them out of its own pages too. A scan that does not sign in to the hosts has many of them, because it often only sees a version number. When you switch this off again, they leave. That is no fix, and critical and known exploited ones stay until a person closes them."},
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		u, err := url.Parse(c.Address)
		if err != nil {
			return nil, err
		}
		if !c.Password.Given() || c.Username == "" {
			return nil, &Problem{Text: "Greenbone needs a user and a password."}
		}
		g := &greenbone{uncertain: c.On("uncertain"), user: c.Username, password: c.Password, tools: t, network: "tcp", address: u.Host, host: u.Host}
		if u.Scheme == "unix" {
			g.network, g.address, g.host = "unix", u.Path, "The socket "+u.Path
		} else if u.Port() == "" {
			g.address = net.JoinHostPort(u.Hostname(), "9390")
		}
		return g, nil
	},
}

type greenbone struct {
	uncertain        bool
	user             string
	password         Secret
	tools            Tools
	network, address string
	host             string // for people
	s                *gmpSession
}

// gmpSession is a connection that is signed in.
type gmpSession struct {
	conn          net.Conn
	in            *bufio.Reader
	free          func() bool
	host          string
	version, role string
	until         time.Time // the end of the answer
}

// quality is the filter for the quality of detection. Findings below 70 % are guesses, and Greenbone itself leaves them
// out unless somebody asks.
func (g *greenbone) quality() string {
	if g.uncertain {
		return "min_qod=0"
	}
	return "min_qod=70"
}

// asked is the version of a unit: the report, and whether the uncertain results are wanted, so that the reports are
// fetched again when that changes.
func (g *greenbone) asked(report string) string {
	if g.uncertain {
		return report + " uncertain"
	}
	return report
}

const mostTasks = 1000 // on a page; gvmd gives no more, whatever it is asked for

func (g *greenbone) open(ctx context.Context) (*gmpSession, error) {
	dialing, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := g.tools.Dial(dialing, g.network, g.address)
	if err != nil {
		return nil, Explain(err, g.host)
	}
	if g.network != "unix" {
		c := g.tools.TLS.Clone()
		c.ServerName, _, _ = net.SplitHostPort(g.address)
		secure := tls.Client(conn, c)
		if err := secure.HandshakeContext(dialing); err != nil {
			conn.Close()
			return nil, Explain(err, g.host)
		}
		conn = secure
	}
	s := &gmpSession{conn: conn, host: g.host, free: context.AfterFunc(ctx, func() { conn.Close() })}
	s.in = bufio.NewReaderSize(s, 32<<10)
	if err := s.signIn(ctx, g); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *gmpSession) close() {
	s.free()
	s.conn.Close()
}

// Read waits for a slow gvmd, but not forever, and not for an answer that never ends. It works a while on a large report before the first byte comes.
func (s *gmpSession) Read(p []byte) (int, error) {
	until := time.Now().Add(quiet)
	if s.until.Before(until) {
		until = s.until
	}
	if err := s.conn.SetReadDeadline(until); err != nil {
		return 0, err
	}
	return s.conn.Read(p)
}

func (s *gmpSession) signIn(ctx context.Context, g *greenbone) error {
	var version struct {
		Version string `xml:"version"`
	}
	if status, err := s.into(ctx, "<get_version/>", &version); err != nil {
		return err
	} else if status != "200" {
		return errNoGMP(g.host, nil)
	}
	if s.version = strings.TrimSpace(version.Version); len(s.version) > 20 || strings.Trim(s.version, "0123456789.") != "" {
		return errNoGMP(g.host, nil)
	}
	password, err := g.password.Read()
	if err != nil {
		return err
	}
	var user, secret strings.Builder
	xml.EscapeText(&user, []byte(g.user))
	xml.EscapeText(&secret, []byte(password))
	var signedIn struct {
		Role string `xml:"role"`
	}
	status, err := s.into(ctx, "<authenticate><credentials><username>"+user.String()+"</username><password>"+secret.String()+"</password></credentials></authenticate>", &signedIn)
	if err != nil {
		return err
	}
	if status != "200" {
		return &Problem{Text: "Greenbone refused the user name or the password.", Do: "Check both. The user must be one of Greenbone itself.", Wait: true, Err: errors.New("authenticate: status " + short(status))}
	}
	s.role = signedIn.Role
	return nil
}

func short(status string) string { return status[:min(len(status), 3)] }

func errNoGMP(host string, err error) error {
	return &Problem{Text: host + " does not speak GMP.", Do: "Give the address of gvmd, usually with port 9390. The web page and the scanner itself speak something else.", Err: err}
}

// send asks something and returns the status of the answer, and the answer up to its end.
func (s *gmpSession) send(ctx context.Context, command string) (status string, answer io.Reader, err error) {
	if ctx.Err() != nil {
		return "", nil, ctx.Err()
	}
	s.until = time.Now().Add(longest)
	s.conn.SetWriteDeadline(time.Now().Add(time.Minute))
	if _, err := io.WriteString(s.conn, command); err != nil {
		return "", nil, s.broken(ctx, err)
	}
	e := &element{r: s.in}
	head, err := e.head()
	if err != nil {
		if errors.Is(err, errNoXML) {
			return "", nil, errNoGMP(s.host, err)
		}
		return "", nil, s.broken(ctx, err)
	}
	name := command[1 : 1+strings.IndexAny(command[1:], " />")]
	start := xml.StartElement{}
	if t, err := xml.NewDecoder(bytes.NewReader(head)).Token(); err != nil {
		return "", nil, errNoGMP(s.host, err)
	} else if start, _ = t.(xml.StartElement); start.Name.Local != name+"_response" && start.Name.Local != "gmp_response" {
		return "", nil, errNoGMP(s.host, nil)
	}
	for _, a := range start.Attr {
		if a.Name.Local == "status" {
			status = a.Value
		}
	}
	return status, io.MultiReader(bytes.NewReader(head), e), nil
}

func (s *gmpSession) broken(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return Explain(err, s.host)
}

// into reads an answer that is small enough for the memory.
func (s *gmpSession) into(ctx context.Context, command string, v any) (status string, err error) {
	status, answer, err := s.send(ctx, command)
	if err != nil {
		return "", err
	}
	limited := &io.LimitedReader{R: answer, N: 1 << 20}
	if _, long := v.(*gmpTasks); long {
		limited.N = MostList
	}
	if err := xml.NewDecoder(limited).Decode(v); err != nil {
		if _, ok := errors.AsType[net.Error](err); ok || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
			return "", s.broken(ctx, err)
		}
		if p, ok := errors.AsType[*Problem](err); ok {
			return "", p
		}
		if limited.N <= 0 {
			return "", &Problem{Text: "An answer of Greenbone is larger than FlawForge reads."}
		}
		return "", errNoGMP(s.host, errors.New("the answer is not XML"))
	}
	_, err = io.Copy(io.Discard, limited)
	return status, err
}

type gmpTask struct {
	ID    string `xml:"id,attr"`
	Name  string `xml:"name"`
	Usage string `xml:"usage_type"`
	Of    struct {
		Report struct {
			ID string `xml:"id,attr"`
		} `xml:"report"`
	} `xml:"last_report"`
}

// gmpPage is the tasks of an answer. Many more than were asked for are a mistake, and could fill the memory.
type gmpPage []gmpTask

// UnmarshalXML adds one task.
func (p *gmpPage) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if len(*p) == 10*mostTasks {
		return errTooMany
	}
	var t gmpTask
	if err := d.DecodeElement(&t, &start); err != nil {
		return err
	}
	*p = append(*p, t)
	return nil
}

type gmpTasks struct {
	Tasks gmpPage `xml:"task"`
	Count struct {
		Filtered int `xml:"filtered"`
	} `xml:"task_count"`
}

// tasks lists the scan tasks that the user may see.
func (s *gmpSession) tasks(ctx context.Context) (units []Unit, all int, err error) {
	known, kept := map[string]bool{}, room{}
	for first := 1; ; {
		var page gmpTasks
		status, err := s.into(ctx, fmt.Sprintf(`<get_tasks usage_type="scan" filter="apply_overrides=0 first=%d rows=%d sort=name"/>`, first, mostTasks), &page)
		if err != nil {
			return nil, 0, err
		}
		if status != "200" {
			return nil, 0, &Problem{Text: "The user of Greenbone may not list the tasks.", Do: "Give it the role Observer.", Wait: true, Err: errors.New("get_tasks: status " + short(status))}
		}
		fresh := false
		for _, t := range page.Tasks {
			if t.ID == "" || known[t.ID] {
				continue
			}
			known[t.ID], fresh = true, true
			if err := kept.take(t.ID, t.Of.Report.ID, t.Name); err != nil {
				return nil, 0, err
			}
			if t.Usage == "audit" {
				continue
			}
			if all++; t.Of.Report.ID != "" {
				units = append(units, Unit{Key: t.ID, Version: t.Of.Report.ID, Name: strings.Join(strings.Fields(t.Name), " ")})
			}
		}
		// The administrator of Greenbone can set a smaller page.
		if first += len(page.Tasks); !fresh || first > page.Count.Filtered {
			return units, all, nil
		}
	}
}

func (g *greenbone) Check(ctx context.Context) (string, error) {
	s, err := g.open(ctx)
	if err != nil {
		return "", err
	}
	defer s.close()
	units, all, err := s.tasks(ctx)
	if err != nil {
		return "", err
	}
	text := fmt.Sprintf("Works. The user sees %d scan tasks, %d of them with a finished report.", all, len(units))
	if all == 0 {
		text = "The sign-in works, but the user sees no scan task. In Greenbone, add it as an observer of the tasks."
	}
	return strings.TrimSpace(text + " " + s.note()), nil
}

func (s *gmpSession) note() string {
	switch s.role {
	case "Admin", "Super Admin", "User":
		return "The user has the role " + s.role + " in Greenbone. The role Observer is enough for FlawForge and safer."
	}
	return ""
}

func (g *greenbone) List(ctx context.Context, _ string) (*Listing, error) {
	g.Done()
	s, err := g.open(ctx)
	if err != nil {
		return nil, err
	}
	g.s = s
	units, all, err := s.tasks(ctx)
	if err != nil {
		g.Done()
		return nil, err
	}
	for i := range units {
		units[i].Version = g.asked(units[i].Version)
	}
	out := &Listing{Units: units, Note: s.note()}
	if all == 0 {
		out.Note = "The user sees no scan task. In Greenbone, add it as an observer of the tasks."
	}
	return out, nil
}

func (g *greenbone) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	for try := 1; ; try++ {
		fresh := g.s == nil
		if fresh {
			s, err := g.open(ctx)
			if err != nil {
				return nil, err
			}
			g.s = s
		}
		list, again, err := g.report(ctx, u)
		// gvmd closes a connection that was quiet for some minutes.
		if err != nil && again && !fresh && try == 1 && ctx.Err() == nil {
			continue
		}
		return list, err
	}
}

func (g *greenbone) report(ctx context.Context, u *Unit) (list []report.Report, again bool, err error) {
	var id strings.Builder
	version, _, _ := strings.Cut(u.Version, " ")
	xml.EscapeText(&id, []byte(version))
	// Without ignore_pagination only the first page comes, and without result_hosts_only=0 the hosts where everything is
	// fixed are missing.
	status, answer, err := g.s.send(ctx, `<get_reports report_id="`+id.String()+`" details="1" ignore_pagination="1" filter="apply_overrides=0 levels=chmlg `+g.quality()+` first=1 rows=-1 result_hosts_only=0"/>`)
	if err != nil {
		g.Done()
		return nil, true, err
	}
	if status != "200" {
		g.Done()
		if status == "404" {
			return nil, false, ErrGone
		}
		return nil, false, &Problem{Text: "The user of Greenbone may not read the report of a task that it sees.", Do: "Give it the role Observer, and add it as an observer of the task.", Err: fmt.Errorf("get_reports: status %s, task %q", short(status), clip(u.Name, 100))}
	}
	list, err = report.Parse(answer, MostReport)
	if err == nil {
		return list, false, nil
	}
	g.Done() // the rest of the answer is still on its way
	if damaged := new(report.Error); errors.As(err, &damaged) {
		return nil, false, err
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return nil, true, Explain(err, g.host)
}

// Done closes the connection after a round.
func (g *greenbone) Done() {
	if g.s != nil {
		g.s.close()
		g.s = nil
	}
}

// element reads one XML element from a connection that stays open, and ends where it ends. It looks at nothing but the
// tags; what is in them is for a parser.
type element struct {
	r     *bufio.Reader
	depth int
	begun bool
	done  bool
	err   error

	state byte    // text, or what kind of tag it is in
	quote byte    // of the attribute it is in
	last  [2]byte // the bytes before
	n     int     // since the tag began
}

const (
	inText = iota
	inTag  // behind <
	inOpen
	inClose
	inOther // <? or <!
	inComment
	inData
)

var errNoXML = errors.New("the answer is not XML")

func (e *element) Read(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n := 0
	for n < len(p) && !e.done {
		if n > 0 && e.r.Buffered() == 0 {
			return n, nil // what is there goes on before the next wait
		}
		c, err := e.r.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			e.err = err
			return n, err
		}
		p[n] = c
		n++
		e.step(c)
		// A parser keeps each open tag, and one tag or text as a whole.
		if e.depth > 100 || e.n > 8<<20 || e.state == inOpen && e.n > 1<<20 {
			e.err = errTooMany
			return n, e.err
		}
	}
	if n == 0 && e.done {
		return 0, io.EOF
	}
	return n, nil
}

func (e *element) step(c byte) {
	e.n++
	switch e.state {
	case inText:
		if c == '<' {
			e.state, e.n = inTag, 0
		}
	case inTag:
		switch c {
		case '/':
			e.state = inClose
		case '!', '?':
			e.state = inOther
		default:
			e.state, e.quote, e.begun = inOpen, 0, true
		}
	case inClose:
		if c == '>' {
			e.state = inText
			e.depth--
			e.done = e.depth <= 0
		}
	case inOpen:
		switch {
		case e.quote != 0:
			if c == e.quote {
				e.quote = 0
			}
		case c == '"' || c == '\'':
			e.quote = c
		case c == '>':
			if e.state = inText; e.last[1] != '/' {
				e.depth++
			} else {
				e.done = e.depth == 0
			}
		}
	case inOther:
		switch {
		case e.n == 3 && c == '-' && e.last[1] == '-':
			e.state, e.n = inComment, 0
			c = 0
		case c == '[' && e.n == 8:
			e.state, e.n = inData, 0
			c = 0
		case c == '>':
			e.state = inText
		}
	case inComment:
		if c == '>' && e.last == [2]byte{'-', '-'} {
			e.state = inText
		}
	case inData:
		if c == '>' && e.last == [2]byte{']', ']'} {
			e.state = inText
		}
	}
	e.last = [2]byte{e.last[1], c}
}

// head reads up to the end of the first tag.
func (e *element) head() ([]byte, error) {
	var out []byte
	one := make([]byte, 1)
	for !e.begun || e.state == inOpen {
		if _, err := e.Read(one); err != nil {
			return nil, err
		}
		if out = append(out, one[0]); len(out) > 16<<10 || !e.begun && len(bytes.TrimSpace(out)) > 0 && bytes.TrimSpace(out)[0] != '<' {
			return nil, errNoXML
		}
	}
	return out, nil
}
