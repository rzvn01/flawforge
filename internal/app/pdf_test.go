package app

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// Names and texts from scanners stay text in the PDF file of the report: no part of one becomes a command of the page,
// a very long one is cut with a word about it, and a character that the fonts do not have is counted at the end.
func TestTextsOfScannersStayTextInThePDFOfTheReport(t *testing.T) {
	name := `web (prod) \ ) Tj ET /F1 99 Tf Ștefan`
	m := &Management{Period: &ReportPeriod{First: "2026-12-01", Last: "2026-12-31"}, Scope: &scope{Kind: allTeams, Name: name}, Made: "2026-12-31",
		Sentence: name, Sources: []string{name}, Rules: []string{name, strings.Repeat("x(", 3000), strings.Repeat("x(", 3000), strings.Repeat("x(", 3000), strings.Repeat("x(", 3000)}}
	data := m.PDF()
	if !bytes.Equal(data, m.PDF()) {
		t.Error("the same report gives other bytes")
	}
	text := regexp.MustCompile(`^BT /F[12] [\d.]+ Tf [\d.]+ [\d.]+ Td \(((?:\\[()\\]|\\[0-7]{3}|[^\\()])*)\) Tj ET$`)
	line := regexp.MustCompile(`^[\d.]+ G 0\.5 w \d+ [\d.]+ m \d+ [\d.]+ l S$`)
	pages := bytes.Split(data, []byte("\nstream\n"))[1:]
	if len(pages) < 2 {
		t.Fatal("pages:", len(pages))
	}
	var words, tight strings.Builder
	for _, page := range pages {
		body, _, _ := bytes.Cut(page, []byte("endstream"))
		for _, l := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
			found := text.FindStringSubmatch(l)
			if found == nil && !line.MatchString(l) {
				t.Fatalf("neither a text nor a line: %q", l)
			}
			if found != nil {
				words.WriteString(found[1] + " ")
				tight.WriteString(strings.ReplaceAll(found[1], " ", ""))
			}
		}
	}
	if n := strings.Count(words.String(), `web \(prod\) \\ \) Tj ET /F1 99 Tf ?tefan`); n < 3 {
		t.Error("the name is there as it is", n, "times")
	}
	if n := strings.Count(tight.String(), `x\(`); n != 4000 {
		t.Error("of the long text:", n)
	}
	for _, want := range []string{`[cuthere,theExcelfilehasallofit]`, `1nameorwordhascharacters`, `TheExcelfilehasthemastheyare.`} {
		if !strings.Contains(tight.String(), want) {
			t.Errorf("no %q", want)
		}
	}
}

// The line about images that are counted more than once says how many open findings are on how many images.
func TestThePDFSaysTheFindingsOnTheRepeatedImages(t *testing.T) {
	m := &Management{Period: &ReportPeriod{First: "2026-12-01", Last: "2026-12-31"}, Scope: &scope{Kind: allTeams, Name: "All"}, Made: "2026-12-31",
		Versions: &Versions{Again: 12, Open: 340, Overdue: 3}}
	text := regexp.MustCompile(`\(((?:\\[()\\]|\\[0-7]{3}|[^\\()])*)\) Tj ET`)
	var tight strings.Builder
	for _, found := range text.FindAllStringSubmatch(string(m.PDF()), -1) {
		tight.WriteString(strings.ReplaceAll(found[1], " ", ""))
	}
	for _, want := range []string{"Countedmorethanonce:340openfindingson12images.", "3ofthemarepastdue."} {
		if !strings.Contains(tight.String(), want) {
			t.Errorf("no %q in %q", want, tight.String())
		}
	}
	if strings.Contains(tight.String(), "12of340") {
		t.Error("the images are said as a part of the findings")
	}
	m.Versions = &Versions{Again: 1, Open: 1}
	tight.Reset()
	for _, found := range text.FindAllStringSubmatch(string(m.PDF()), -1) {
		tight.WriteString(strings.ReplaceAll(found[1], " ", ""))
	}
	if !strings.Contains(tight.String(), "Countedmorethanonce:1openfindingon1image.") {
		t.Errorf("one finding on one image: %q", tight.String())
	}
}
