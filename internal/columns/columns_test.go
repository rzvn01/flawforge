package columns

import (
	"reflect"
	"testing"
)

type row struct{ name, group string }

var says = Says[row]{"name": func(r *row) string { return r.name }, "group": func(r *row) string { return r.group }}

func TestRead(t *testing.T) {
	names := []string{"name", "group"}
	f, err := Read(`{"group":{"text":"We"},"name":{"not":["b"]}}`, names)
	if err != nil || f["group"].Text != "We" || f["name"].Not[0] != "b" {
		t.Fatal(f, err)
	}
	if again, err := Read(f.String(), names); err != nil || !reflect.DeepEqual(again, f) {
		t.Fatal(again, err)
	}
	for _, text := range []string{"x", `{"os":{"text":"a"}}`, `{"name":{"like":"a"}}`, `{"name":{}} {}`, `[]`} {
		if _, err := Read(text, names); err == nil {
			t.Error("accepted", text)
		}
	}
}

func TestFigures(t *testing.T) {
	for _, x := range []struct {
		cell, asked string
		want        bool
	}{
		{"9.8", ">= 9", true}, {"8.9", ">=9", false}, {"9", ">9", false}, {"1,203", "> 1000", true}, {"40%", "<50%", true}, {"", "<5", false}, {"none", ">1", false}, {"12 of 40", ">1", false}, {"a>1b", "a>1", true}, {"19", "9", true},
	} {
		if HasText(x.cell, x.asked) != x.want {
			t.Errorf("%q %q: expected %t", x.cell, x.asked, x.want)
		}
	}
}

func TestNarrow(t *testing.T) {
	rows := []row{{"a", "Web"}, {"b", "Web"}, {"c", ""}, {"d", "Database"}}
	none := []string{}
	for _, x := range []struct {
		by   Filters
		want string
	}{
		{nil, "abcd"},
		{Filters{"group": {Text: "WEB "}}, "ab"},
		{Filters{"group": {Only: &[]string{"", "Database"}}}, "cd"},
		{Filters{"group": {Only: &none}}, ""},
		{Filters{"group": {Not: []string{"Web"}}, "name": {Not: []string{"c"}}}, "d"},
		{Filters{"unknown": {Text: "a"}}, ""},
	} {
		got := ""
		for _, r := range Narrow(rows, x.by, says) {
			got += r.name
		}
		if got != x.want {
			t.Errorf("%s: %q, expected %q", x.by, got, x.want)
		}
	}
	if len(rows) != 4 || rows[0].name != "a" {
		t.Error("the list was changed")
	}
	if got := Values(rows, says["group"]); !reflect.DeepEqual(got, []Value{{"Web", 2}, {"", 1}, {"Database", 1}}) {
		t.Error(got)
	}
}
