package server

import (
	"maps"
	"net/url"
	"slices"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/store"
)

// What a column of a list says, for the filter in its heading: a page has only some of the rows, so it has to ask.

const whatColumns = "What the rows of this list say in one column, each text once, in the order of the column. The filters of the list count; of the filter of the column itself only its text"

// mostColumnValues is as many as somebody still looks through. A part of the text brings the others.
const mostColumnValues = 200

type columnPage struct {
	Items []columns.Value `json:"items"`
	Total int             `json:"total" about:"How many there are. Only the first 200 come."`
}

// ofColumn are the parameters of the list with the one that names the column.
func ofColumn(list []param) []param {
	out := []param{}
	for _, p := range list {
		if p.columns != nil {
			out = append(out, param{name: "column", words: p.columns, needed: true, about: "The column."})
		}
		if p.name != "sort" && p.name != "direction" {
			out = append(out, p)
		}
	}
	return out
}

func columnPageOf(all []columns.Value) columnPage {
	return columnPage{all[:min(mostColumnValues, len(all))], len(all)}
}

// columnValues answers for a list that comes from the state alone.
func columnValues(kind string) route {
	return func(s *Server, c *call) (any, error) {
		column := takeColumn(c.q)
		switch kind {
		case "sca":
			return columnPageOf(c.checks.ColumnValues(c.q, column)), nil
		case "others":
			return columnPageOf(app.OtherValues(c.q, c.others, column)), nil
		case "decisions":
			listOfDecisions(c)
		case "":
			if err := s.syncHolders(c); err != nil {
				return nil, err
			}
		default:
			c.q.Set("kind", kind)
		}
		all, err := c.ColumnValues(c.q, c.who, column)
		return columnPageOf(all), err
	}
}

// ownValues answers for the lists that need more than the state.
func ownValues(list string) route {
	return func(s *Server, c *call) (any, error) {
		column := takeColumn(c.q)
		switch list {
		case "tickets":
			rows, err := s.ticketRows(c, false)
			return columnPageOf(app.TicketValues(c.q, rows, column)), err
		case "changes":
			all, total, err := s.db.ChangeValues(c.ctx(), c.Since(app.Period(c.q.Get("days"))), c.q.Get("change"), c.HistoryOf(c.q.Get("team")), changeFilters(c), column, mostColumnValues)
			return columnPage{all, total}, err
		}
		by, err := columns.Read(c.q.Get("columns"), slices.Collect(maps.Keys(reportedSays)))
		if err != nil {
			return nil, err
		}
		c.q.Set("columns", by.ToChoose(column).String())
		c.q.Set("sort", column)
		c.q.Set("direction", "asc")
		return columnPageOf(columns.Values(s.assetsFor(c), reportedSays[column])), nil
	}
}

func takeColumn(q url.Values) string {
	column := q.Get("column")
	q.Del("column")
	return column
}

// changeFilters are the filters in the headings of the list of changes. What they may be was checked before.
func changeFilters(c *call) columns.Filters {
	by, _ := columns.Read(c.q.Get("columns"), store.ChangeColumns)
	return by
}
