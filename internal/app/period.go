package app

import (
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// ReportPeriod is the time that a report is about. Its figures are compared with those at the end of the day before.
type ReportPeriod struct {
	ID    string `json:"id"` // 30, month, quarter or dates
	First string `json:"first"`
	Last  string `json:"last"`
	Name  string `json:"name"` // in a sentence, such as "in November 2026"

	first, last int
}

func dayNumber(text string) (int, bool) {
	t, err := time.Parse(time.DateOnly, text)
	return int(t.Unix() / 86400), err == nil
}

func dayOf(year int, month time.Month, day int) int {
	return int(time.Date(year, month, day, 0, 0, 0, 0, time.UTC).Unix() / 86400)
}

func longDay(d int) string { return time.Unix(int64(d)*86400, 0).UTC().Format("2 January 2006") }

// PeriodOf reads the period of a request: the last 30 days, the last whole month or quarter, or two dates.
func (w *World) PeriodOf(q url.Values) (*ReportPeriod, error) {
	today := w.today()
	at := w.rules.Now.UTC()
	p := &ReportPeriod{ID: q.Get("period"), last: today}
	switch p.ID {
	case "", "30":
		p.ID, p.first = "30", today-ReportDays+1
	case "month":
		p.first, p.last = dayOf(at.Year(), at.Month()-1, 1), dayOf(at.Year(), at.Month(), 1)-1
	case "quarter":
		start := at.Month() - (at.Month()-1)%3
		p.first, p.last = dayOf(at.Year(), start-3, 1), dayOf(at.Year(), start, 1)-1
	case "dates":
		var from, to bool
		p.first, from = dayNumber(q.Get("from"))
		p.last, to = dayNumber(q.Get("to"))
		if !from || !to || p.first < dayOf(2000, 1, 1) {
			return nil, fail(bad, "Choose the first and the last day")
		}
		if p.first > p.last || p.last > today {
			return nil, fail(bad, "The first day must not be after the last one, and the last one not in the future")
		}
	default:
		return nil, fail(bad, "Unknown period")
	}
	p.First, p.Last, p.Name = isoDay(p.first), isoDay(p.last), p.name(today)
	return p, nil
}

func (p *ReportPeriod) name(today int) string {
	first, end := time.Unix(int64(p.first)*86400, 0).UTC(), time.Unix(int64(p.last+1)*86400, 0).UTC()
	switch {
	case p.ID == "30":
		return "in the last 30 days"
	case first.Day() == 1 && first.AddDate(0, 1, 0).Equal(end):
		return first.Format("in January 2006")
	case first.Day() == 1 && first.Month()%3 == 1 && first.AddDate(0, 3, 0).Equal(end):
		return fmt.Sprintf("in the %s quarter of %d", []string{"first", "second", "third", "fourth"}[first.Month()/3], first.Year())
	case p.first == p.last:
		return "on " + longDay(p.first)
	case p.last == today:
		return "since " + longDay(p.first)
	}
	return "from " + longDay(p.first) + " to " + longDay(p.last)
}

// series are the values of one figure by day, the days in order.
type series[T any] []dated[T]

type dated[T any] struct {
	day   int
	value T
}

func (s *series[T]) add(day string, v T) {
	if d, ok := dayNumber(day); ok {
		*s = append(*s, dated[T]{d, v})
	}
}

// gap is how old a figure may be to stand for a day on which the app did not run.
const gap = 7

// at returns the value at the end of a day, or the latest one shortly before it.
func (s series[T]) at(day int) (v *T, on int) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i].day <= day {
			if day-s[i].day > gap {
				return nil, 0
			}
			return &s[i].value, s[i].day
		}
	}
	return nil, 0
}

// pair is a figure at both ends of a period. A history that begins later gives its first day for the earlier end.
type pair[T any] struct {
	then, now *T
	from, to  int
}

func (s series[T]) compare(p *ReportPeriod, live *T, today int) (x pair[T]) {
	if x.now, x.to = s.at(p.last); p.last == today {
		x.now, x.to = live, today
	}
	if x.now == nil {
		return
	}
	if x.then, x.from = s.at(p.first - 1); x.then != nil {
		if x.from >= x.to {
			x.then, x.from = nil, 0 // there was nothing in the whole period: a day is not compared with itself
		}
		return
	}
	for i := range s {
		if s[i].day >= p.first && s[i].day < x.to {
			x.then, x.from = &s[i].value, s[i].day
			return
		}
	}
	return
}

// thousands writes a number for people.
func thousands(n int) string {
	text := strconv.Itoa(max(n, -n))
	for i := len(text) - 3; i > 0; i -= 3 {
		text = text[:i] + "," + text[i:]
	}
	if n < 0 {
		return "-" + text
	}
	return text
}

func several(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return thousands(n) + " " + word + "s"
}
