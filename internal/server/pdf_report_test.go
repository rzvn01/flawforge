package server

import (
	tables "encoding/csv"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// textOfPDF is every text of a PDF file of this app in its order, with one space between.
func textOfPDF(data []byte) string {
	var out strings.Builder
	for _, m := range regexp.MustCompile(`Td \(((?:\\.|[^\\)])*)\) Tj`).FindAllSubmatch(data, -1) {
		text := regexp.MustCompile(`\\([0-7]{3}|.)`).ReplaceAllStringFunc(string(m[1]), func(x string) string {
			if len(x) == 4 {
				n, _ := strconv.ParseUint(x[1:], 8, 8)
				return string(rune(n))
			}
			return x[1:]
		})
		out.WriteString(text + " ")
	}
	// The dash that stands for the minus sign.
	return strings.ReplaceAll(strings.Join(strings.Fields(out.String()), " "), "\u0096", "−")
}

// The PDF file of the report says what the CSV file says, row by row, and team readers get it as little as that one.
func TestTheReportAsPDFHasTheNumbersOfTheCSVFile(t *testing.T) {
	demo, admin := demoServer(t), &person{t: t}
	for _, query := range []string{"", "?period=quarter"} {
		plain := admin.send(demo, http.MethodGet, v1+"/exports/comparison.csv"+query, "", nil)
		made := admin.send(demo, http.MethodGet, v1+"/exports/comparison.pdf"+query, "", nil)
		if plain.Code != http.StatusOK || made.Code != http.StatusOK {
			t.Fatal(plain.Code, made.Code)
		}
		equal(t, "kind", made.Header().Get("Content-Type"), pdfType)
		if d := made.Header().Get("Content-Disposition"); !strings.HasSuffix(d, `.pdf"`) {
			t.Error(d)
		}
		lines := tables.NewReader(strings.NewReader(strings.TrimPrefix(plain.Body.String(), "\ufeff")))
		lines.FieldsPerRecord = -1
		rows, err := lines.ReadAll()
		ok(t, err)
		text, compared := textOfPDF(made.Body.Bytes()), 0
		for _, row := range rows[1:] {
			var cells []string
			for _, cell := range row[1:] {
				if cell != "" {
					cells = append(cells, strings.TrimPrefix(cell, "'"))
				}
			}
			if row[0] == "Report" {
				if row[1] == "Summary" && !strings.Contains(text, row[9]) {
					t.Error("no sentence", row[9])
				}
				continue
			}
			compared++
			if want := strings.Join(strings.Fields(strings.Join(cells, " ")), " "); !strings.Contains(text, want) {
				t.Errorf("%s: no row %q", query, want)
			}
		}
		if strings.Contains(text, "do not have") {
			t.Error("a character was lost")
		}
		if compared < 15 {
			t.Error("only", compared, "rows")
		}
	}
	teams, by := twoTeams(t, true)
	if got := by["tom"].send(teams, http.MethodGet, v1+"/exports/comparison.pdf", "", nil); got.Code != by["tom"].send(teams, http.MethodGet, v1+"/exports/comparison.csv", "", nil).Code || got.Code == http.StatusOK {
		t.Error("team reader", got.Code)
	}
}
