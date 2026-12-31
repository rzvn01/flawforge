package server

import (
	"archive/zip"
	"bytes"
	tables "encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sheetsOf reads a file of Excel: the names of its sheets and their rows, every cell as the CSV file says it.
func sheetsOf(t *testing.T, data []byte) (names []string, sheets [][][]string) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	ok(t, err)
	read := func(name string, into any) bool {
		f, err := z.Open(name)
		if err != nil {
			return false
		}
		defer f.Close()
		text, err := io.ReadAll(f)
		ok(t, err)
		ok(t, xml.Unmarshal(text, into))
		return true
	}
	var book struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
		} `xml:"sheets>sheet"`
	}
	read("xl/workbook.xml", &book)
	for i, s := range book.Sheets {
		var sheet struct {
			Rows []struct {
				Cells []struct {
					At    string `xml:"r,attr"`
					Style int    `xml:"s,attr"`
					Value string `xml:"v"`
					Text  string `xml:"is>t"`
				} `xml:"c"`
			} `xml:"sheetData>row"`
		}
		if !read("xl/worksheets/sheet"+strconv.Itoa(i+1)+".xml", &sheet) {
			t.Fatal("no sheet", s.Name)
		}
		var rows [][]string
		for _, r := range sheet.Rows {
			var row []string
			for _, c := range r.Cells {
				column := 0
				for _, letter := range strings.TrimRight(c.At, "0123456789") {
					column = column*26 + int(letter-'A') + 1
				}
				for len(row) < column-1 {
					row = append(row, "")
				}
				value := c.Text + c.Value
				if c.Style == 2 || c.Style == 3 {
					days, err := strconv.ParseFloat(value, 64)
					ok(t, err)
					at := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC).Add(time.Duration(days*86400*1000+0.5) * time.Millisecond)
					value = at.Format(map[int]string{2: time.DateOnly, 3: time.RFC3339}[c.Style])
				}
				row = append(row, value)
			}
			rows = append(rows, row)
		}
		names, sheets = append(names, s.Name), append(sheets, rows)
	}
	return
}

// sameCell tells whether a cell of Excel says what the cell of the CSV file says.
func sameCell(excel, plain string) bool {
	if excel == plain || "'"+excel == plain {
		return true
	}
	a, err := time.Parse(time.RFC3339, excel)
	b, other := time.Parse(time.RFC3339, plain)
	return err == nil && other == nil && a.Sub(b).Abs() < time.Second
}

// Every CSV file is also there as a file of Excel, with the same cells, for the same people.
func TestEveryListIsAlsoAFileOfExcel(t *testing.T) {
	demo, admin := demoServer(t), &person{t: t}
	teams, by := twoTeams(t, true)
	queries := map[string][]string{
		"decisions":           {"", "?list=rules", "?list=events"},
		"vulnerability-hosts": {"?cve=CVE-1", "?cve=" + demo.fresh().Inv.CVEs[0].ID},
		"decision-set":        {"?id=nothing"},
		"findings-to-accept":  {"?noFix=true&severity=high"},
	}
	seen := 0
	for path := range api {
		name, found := strings.CutSuffix(strings.TrimPrefix(path, v1+"/exports/"), ".csv")
		if !found || name == path {
			continue
		}
		seen++
		if api[v1+"/exports/"+name+".xlsx"] == nil {
			t.Error("no file of Excel for", name)
			continue
		}
		for _, query := range append([]string{""}, queries[name]...) {
			for who, ask := range map[string]struct {
				s *Server
				p *person
			}{"admin": {demo, admin}, "team reader": {teams, by["tom"]}} {
				at := v1 + "/exports/" + name
				plain := ask.p.send(ask.s, http.MethodGet, at+".csv"+query, "", nil)
				excel := ask.p.send(ask.s, http.MethodGet, at+".xlsx"+query, "", nil)
				if plain.Code != excel.Code {
					t.Errorf("%s %s%s: %d and %d", who, name, query, plain.Code, excel.Code)
				}
				if plain.Code != http.StatusOK || excel.Code != http.StatusOK {
					continue
				}
				if d := excel.Header().Get("Content-Disposition"); !strings.HasSuffix(d, `.xlsx"`) {
					t.Error(name, d)
				}
				lines := tables.NewReader(strings.NewReader(strings.TrimPrefix(plain.Body.String(), "\ufeff")))
				lines.FieldsPerRecord = -1
				rows, err := lines.ReadAll()
				ok(t, err)
				sheetNames, sheets := sheetsOf(t, excel.Body.Bytes())
				if who == "team reader" && strings.Contains(strings.ToLower(fmt.Sprint(sheets)), "zzmark") {
					t.Error("another team's", name)
				}
				if name == "comparison" {
					if !slices.Contains(sheetNames, "Figures") || !slices.Contains(sheetNames, "By day") || len(sheets) < 4 {
						t.Error(sheetNames)
					}
					continue
				}
				if len(sheets) != 1 || len(sheets[0]) != len(rows) {
					t.Errorf("%s %s%s: %d rows and %d", who, name, query, len(sheets[0]), len(rows))
					continue
				}
				if name == "audit-trail" { // its last lines say when it was made
					rows, sheets[0] = rows[:len(rows)-3], sheets[0][:len(rows)-3]
				}
				for i, row := range rows {
					for k, cell := range row {
						got := ""
						if k < len(sheets[0][i]) {
							got = sheets[0][i][k]
						}
						if !sameCell(got, cell) {
							t.Fatalf("%s %s%s: row %d, column %s: %q and %q", who, name, query, i, rows[0][k], got, cell)
						}
					}
				}
			}
		}
	}
	if seen < 12 {
		t.Error("only", seen, "files")
	}
}
