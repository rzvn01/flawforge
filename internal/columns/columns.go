// Package columns narrows a list by what its rows say in single columns, as the filter in the heading of a table does.
package columns

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Filter is what one column is narrowed to. The texts are those that the page shows.
type Filter struct {
	Text string    `json:"text,omitempty"` // a part of it; upper and lower case are the same
	Only *[]string `json:"only,omitempty"` // one of these; an empty list lets nothing through
	Not  []string  `json:"not,omitempty"`  // none of these
}

// Filters has the filter of each column that has one.
type Filters map[string]Filter

const (
	mostText   = 200
	mostValues = 500
)

// Read understands the parameter of an address, for a list with these columns.
func Read(text string, names []string) (Filters, error) {
	if text == "" {
		return nil, nil
	}
	out := Filters{}
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	if err := d.Decode(&out); err != nil || d.More() {
		return nil, errors.New(`columns is a JSON object such as {"group":{"text":"web"}}`)
	}
	for name, f := range out {
		switch {
		case !slices.Contains(names, name):
			return nil, errors.New("columns can have " + strings.Join(names, ", "))
		case len(f.Text) > mostText || f.Only != nil && len(*f.Only) > mostValues || len(f.Not) > mostValues:
			return nil, errors.New("a filter in columns is too long")
		}
	}
	return out, nil
}

var (
	compared = regexp.MustCompile(`^(>=|<=|>|<)\s*([\d,]+(?:\.\d+)?)%?$`)
	figure   = regexp.MustCompile(`^[\d,]+(?:\.\d+)?%?$`)
)

// Compared reads a text such as ">= 9".
func Compared(text string) (sign string, limit float64, ok bool) {
	m := compared.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return "", 0, false
	}
	limit, err := strconv.ParseFloat(strings.ReplaceAll(m[2], ",", ""), 64)
	return m[1], limit, err == nil
}

// HasText tells whether a cell has a text, or is a figure as large or small as asked for.
func HasText(cell, asked string) bool {
	sign, limit, ok := Compared(asked)
	if !ok {
		return strings.Contains(strings.ToLower(cell), strings.ToLower(strings.TrimSpace(asked)))
	}
	if !figure.MatchString(cell) {
		return false
	}
	n, err := strconv.ParseFloat(strings.TrimSuffix(strings.ReplaceAll(cell, ",", ""), "%"), 64)
	if err != nil {
		return false
	}
	switch sign {
	case ">=":
		return n >= limit
	case "<=":
		return n <= limit
	case ">":
		return n > limit
	}
	return n < limit
}

// Fits tells whether a filter lets a text through.
func (f *Filter) Fits(text string) bool {
	return HasText(text, f.Text) &&
		(f.Only == nil || slices.Contains(*f.Only, text)) && !slices.Contains(f.Not, text)
}

// Says has what a row says in each column.
type Says[T any] map[string]func(*T) string

// Narrow returns the rows that all filters let through. It leaves the list that it gets as it is.
func Narrow[T any](rows []T, by Filters, says Says[T]) []T {
	if len(by) == 0 {
		return rows
	}
	out := make([]T, 0, len(rows))
	for i := range rows {
		fits := true
		for name, f := range by {
			if say := says[name]; say == nil || !f.Fits(say(&rows[i])) {
				fits = false
				break
			}
		}
		if fits {
			out = append(out, rows[i])
		}
	}
	return out
}

// Value is a text of a column and how many rows have it.
type Value struct {
	Text string `json:"text"`
	Rows int    `json:"rows"`
}

// Values counts the texts of a column in the order in which the rows have them.
func Values[T any](rows []T, say func(*T) string) []Value {
	out, at := []Value{}, map[string]int{}
	for i := range rows {
		text := say(&rows[i])
		n, seen := at[text]
		if !seen {
			n = len(out)
			at[text], out = n, append(out, Value{Text: text})
		}
		out[n].Rows++
	}
	return out
}

// ToChoose is the filters with which the values of a column are listed: the others count, and of its own only the part of
// the text, so that what is not ticked stays in sight.
func (f Filters) ToChoose(column string) Filters {
	out := Filters{}
	for name, one := range f {
		if name != column {
			out[name] = one
		} else if one.Text != "" {
			out[name] = Filter{Text: one.Text}
		}
	}
	return out
}

// String is the filters as Read takes them.
func (f Filters) String() string {
	if len(f) == 0 {
		return ""
	}
	text, _ := json.Marshal(f) // texts only
	return string(text)
}
