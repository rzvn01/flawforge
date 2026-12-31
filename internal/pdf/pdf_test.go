package pdf

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var shown = regexp.MustCompile(`Td \(((?:\\.|[^\\)])*)\) Tj`)

func texts(data []byte) (out []string) {
	for _, m := range shown.FindAllSubmatch(data, -1) {
		out = append(out, string(m[1]))
	}
	return
}

// check reads the table of the places of the objects, as a reader of PDF does.
func check(t *testing.T, data []byte) {
	t.Helper()
	i := bytes.LastIndex(data, []byte("startxref\n"))
	start, err := strconv.Atoi(strings.Fields(string(data[i+10:]))[0])
	if err != nil || !bytes.HasPrefix(data[start:], []byte("xref\n")) {
		t.Fatal("no table", err)
	}
	for k, line := range strings.Split(string(data[start:]), "\n")[3:] {
		if !strings.HasSuffix(line, " n ") {
			break
		}
		at, _ := strconv.Atoi(line[:10])
		if !bytes.HasPrefix(data[at:], []byte(strconv.Itoa(k+1)+" 0 obj\n")) {
			t.Fatal("wrong place of object", k+1)
		}
	}
}

func TestSameInputSameBytes(t *testing.T) {
	make := func() []byte {
		d := New("Report")
		d.Text("A paragraph.")
		d.Table([]Column{{Name: "Name", Width: 200}, {Name: "Open", Width: 60, Right: true}}, [][]string{{"openssl", "12"}})
		return d.Bytes()
	}
	a := make()
	if !bytes.Equal(a, make()) {
		t.Error("other bytes")
	}
	check(t, a)
}

func TestHostileTextStaysText(t *testing.T) {
	d := New("Report")
	d.Text(`a) Tj ET (b \ c\) <<>> %%EOF`)
	got := texts(d.Bytes())
	if got[1] != `a\) Tj ET \(b \\ c\\\) <<>> %%EOF` {
		t.Errorf("%q", got[1])
	}
}

func TestLongNamesBreakOverLinesAndPages(t *testing.T) {
	d := New("Report")
	name := strings.Repeat("z", 1500)
	rows := [][]string{}
	for range 40 {
		rows = append(rows, []string{name, "7"})
	}
	rows = append(rows, []string{strings.Repeat("y", 100_000), "8"})
	d.Table([]Column{{Name: "Name", Width: 100}, {Name: "Open", Width: 60, Right: true}}, rows)
	data := d.Bytes()
	check(t, data)
	all := strings.Join(texts(data), "")
	if n := strings.Count(all, "z"); n != 40*1500 {
		t.Error("characters of the names:", n)
	}
	// What is cut says so.
	if !strings.Contains(strings.ReplaceAll(all, " ", ""), strings.ReplaceAll("[cut here, the Excel file has all of it]", " ", "")) {
		t.Error("cut without a word")
	}
	pages := bytes.Count(data, []byte("/Type /Page "))
	if pages < 3 || !strings.Contains(all, "Page "+strconv.Itoa(pages)+" of "+strconv.Itoa(pages)) {
		t.Error("pages:", pages)
	}
	heads := 0
	for _, s := range texts(data) {
		if s == "Open" {
			heads++
		}
	}
	if heads < pages-1 {
		t.Error("the head is there", heads, "times on", pages, "pages")
	}
	for _, m := range regexp.MustCompile(`Tf [\d.]+ ([\d.-]+) Td`).FindAllSubmatch(data, -1) {
		if y, _ := strconv.ParseFloat(string(m[1]), 64); y < margin {
			t.Fatal("text below the page", y)
		}
	}
}

func TestCharactersThatTheFontsDoNotHave(t *testing.T) {
	d := New("Report")
	d.Text("Müller – 5 € “quoted”")
	d.Text("Ștefan, host\x00x and Ștefan")
	all := strings.Join(texts(d.Bytes()), " ")
	for _, want := range []string{`M\374ller \226 5 \200 \223quoted\224`, "?tefan, host?x and ?tefan", "2 names or words have characters", "Excel file has them"} {
		if !strings.Contains(strings.Join(strings.Fields(all), " "), want) {
			t.Errorf("no %q in %q", want, all)
		}
	}
	if clean := New("Report").Bytes(); bytes.Contains(clean, []byte("do not have")) {
		t.Error("a note about nothing")
	}
}

// A long text is cut between two characters, and a byte that is no character stays a question mark there too.
func TestACutKeepsWholeCharacters(t *testing.T) {
	d := New("Report")
	d.Text("bad\xffbyte " + strings.Repeat("a", longest-11) + "ü" + strings.Repeat("b", 50))
	d.Text(strings.Repeat("c", longest-1) + "ü" + strings.Repeat("d", 50))
	data := d.Bytes()
	check(t, data)
	all := strings.ReplaceAll(strings.Join(texts(data), ""), " ", "")
	for _, want := range []string{"bad?byte", `a\374[cuthere`, "c[cuthere", "1nameorwordhas"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(all, "bbb") || strings.Contains(all, "ddd") || strings.Contains(all, `c\374`) || strings.Contains(all, `c\303`) {
		t.Error("the cut is in the wrong place")
	}
}
