package upgrade

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// stoppable are the ways in which the first start of this version can break off while it changes the database.
//
// A table that somebody else holds makes the start wait right there, so that it can be killed or cut off at this place. An
// error of PostgreSQL at the n-th change stands for a full disk: it has the same code.
func TestStopsInTheMiddle(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		s := newSite(t)
		all := madeBy(s, version)
		p := s.start(version)
		before, had := all.ada.look(p), s.stored()
		p.stop()

		// after starts this version once more, undisturbed, and compares.
		after := func(on *site, what string) {
			t.Helper()
			p := on.launch(this)
			if !p.waits(60 * time.Second) {
				t.Errorf("%s: the next start does not get ready:\n%s", what, p.said())
				p.kill()
				return
			}
			gone, _ := had.compare(on.stored())
			says(t, true, what+", lost in the database", gone)
			ada := &person{t: t, name: "ada", cookie: all.ada.cookie}
			closed, _ := before.against(ada.look(p))
			says(t, true, what+", closed or later without anybody", closed)
			errors, _ := p.complaints()
			says(t, true, what+", errors of the next start", errors)
			p.stop()
		}
		last := func(p *program) string {
			errors, _ := p.complaints()
			for _, line := range strings.Split(p.said(), "\n") {
				if strings.Contains(line, `"level":"fatal"`) {
					errors = append(errors, line)
				}
			}
			if len(errors) == 0 {
				return "says nothing"
			}
			return errors[len(errors)-1]
		}

		waited := 0
		for _, table := range sorted(had) {
			for _, how := range []string{"killed", "cut off"} {
				on := s.copied()
				hold, err := on.db.Begin(t.Context())
				ok(t, err)
				_, err = hold.Exec(t.Context(), "LOCK TABLE "+table+" IN ROW EXCLUSIVE MODE")
				ok(t, err)
				p := on.launch(this)
				blocked := 0
				for range 100 {
					time.Sleep(30 * time.Millisecond)
					ok(t, hold.QueryRow(t.Context(), "SELECT COALESCE(max(pid), 0) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND pid <> pg_backend_pid()").Scan(&blocked))
					if blocked > 0 {
						break
					}
				}
				if blocked == 0 { // this table is not changed
					hold.Rollback(t.Context())
					p.kill()
					break
				}
				waited++
				what := fmt.Sprintf("%s while it changes %s", how, table)
				if how == "killed" {
					p.kill()
					hold.Rollback(t.Context())
				} else {
					_, err = hold.Exec(t.Context(), "SELECT pg_terminate_backend($1)", blocked)
					ok(t, err)
					hold.Rollback(t.Context())
					if ready := p.waits(20 * time.Second); ready {
						t.Logf("%s: goes on by itself", what)
						p.stop()
					} else {
						t.Logf("%s: %.400s", what, last(p))
						p.kill()
					}
				}
				after(on, what)
			}
		}
		if waited == 0 {
			t.Log("no table is locked by the update")
		}

		// fill has the disk full at the n-th change of the tables, or from it on.
		fill := func(n int, stays bool) (on *site, p *program, ready bool, made int) {
			on = s.copied()
			compare := "="
			if stays {
				compare = ">="
			}
			for _, sql := range []string{
				"CREATE SEQUENCE changes_so_far",
				fmt.Sprintf(`CREATE FUNCTION disk_is_full() RETURNS event_trigger LANGUAGE plpgsql AS $$ BEGIN
					IF nextval('changes_so_far') %s %d THEN RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE = '53100'; END IF; END $$`, compare, n),
				"CREATE EVENT TRIGGER disk_is_full ON ddl_command_end EXECUTE FUNCTION disk_is_full()",
			} {
				_, err := on.db.Exec(t.Context(), sql)
				ok(t, err)
			}
			p = on.launch(this)
			ready = p.waits(15 * time.Second)
			ok(t, on.db.QueryRow(t.Context(), "SELECT last_value FROM changes_so_far").Scan(&made))
			return
		}
		empty := func(on *site) {
			_, err := on.db.Exec(t.Context(), "DROP EVENT TRIGGER disk_is_full")
			ok(t, err)
		}
		most, again := 0, 0
		for n := 1; n < 200 && most == 0; n++ {
			on, p, ready, made := fill(n, false)
			p.kill()
			if ready && made < n {
				most = made
				break
			}
			if ready {
				again++
			}
			empty(on)
			after(on, fmt.Sprintf("disk full once at change %d of the tables", n))
		}
		t.Logf("the update makes %d changes of the tables; the disk was full once at each of them; it went on by itself %d times", most, again)
		for _, n := range []int{1, most / 2, most} {
			what := fmt.Sprintf("disk full from change %d of the tables on", n)
			on, p, ready, _ := fill(max(1, n), true)
			if ready {
				t.Errorf("%s: it gets ready all the same", what)
			}
			said, named := "", strings.Contains(p.said(), "The disk of PostgreSQL is full")
			for _, line := range strings.Split(p.said(), "\n") {
				if strings.Contains(line, "No space left") {
					said = line
				}
			}
			if said == "" || !named {
				t.Errorf("%s: the log does not say why it does not start:\n%s", what, p.said())
			} else {
				t.Logf("%s: %.500s", what, said)
			}
			p.kill()
			empty(on)
			after(on, what)
		}
	})
}
