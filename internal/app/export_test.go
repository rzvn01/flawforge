package app

import "testing"

func TestCSV(t *testing.T) {
	for in, want := range map[string]string{
		"openssl": "openssl", "=1+1": "'=1+1", "a,b": `"a,b"`, `a"b`: `"a""b"`, "  =1": "  '=1", "\t=1": "\"\t'=1\"", "a;=1": `"a;'=1"`, "a; @x": `"a; '@x"`, "a\n+1": "\"a\n'+1\"",
		"＝1": "'＝1", `x;"=1+1;y`: `"x;""'=1+1;y"`, `"=1`: `"""'=1"`, "libc6; libc-bin": `"libc6; libc-bin"`, "a-b=c": "a-b=c", "": "",
		"a;\u3000=1": "\"a;\u3000'=1\"", "\u2003-1": "\u2003'-1", "\x0b=1": "\x0b'=1", "a;\u200b\u2060@x": "\"a;\u200b\u2060'@x\"", "\u3000a=1": "\u3000a=1",
		// A number below zero is no formula: it stays a number, with zeros in front like 007 does. Whatever else begins
		// with a minus keeps the quote, and so does a number behind what may end a cell.
		"-5": "-5", "-120": "-120", "-0.5": "-0.5", "-0": "-0", "-007": "-007", "-2+3": "'-2+3", "-1,5": `"'-1,5"`, "-cmd|' /C calc'!A0": "'-cmd|' /C calc'!A0", "a;-5": `"a;'-5"`, "a\n-5": "\"a\n'-5\"",
		"-": "'-", "--5": "'--5", "-5.": "'-5.", "-.5": "'-.5", "-1.2.3": "'-1.2.3", "-5 ": "'-5 ", "-1e5": "'-1e5", "-5\n": "\"'-5\n\"", "\uff0d5": "'\uff0d5", "+5": "'+5",
	} {
		if got := string(CSV([][]string{{"x", in}})); got != "\ufeffx,"+want+"\r\n" {
			t.Errorf("%q: %q", in, got)
		}
	}
}
