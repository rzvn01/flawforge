package pdf

import "strings"

// The widths of the characters 32 to 126 of the two fonts, in thousandths of the size, from the metrics of the standard
// fonts.
var widths = [2][95]int{
	{ // Helvetica
		278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
		556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
		1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
		667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
		333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
		556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
	},
	{ // Helvetica-Bold
		278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
		556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
		975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
		667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
		333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
		611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
	},
}

// The letters with a mark, from 0xC0 on, are about as wide as these.
const plainLetters = "AAAAAAWCEEEEIIIIDNOOOOO+OUUUUYPbaaaaaamceeeeiiiionooooo+ouuuuypy"

func width(font int, b byte) int {
	switch {
	case b >= 32 && b <= 126:
		return widths[font][b-32]
	case b >= 0xC0:
		return widths[font][plainLetters[b-0xC0]-32]
	case b == 0x96: // en dash
		return 556
	}
	return 1000 // too wide only breaks a line early
}

// The characters that WinAnsi has from 0x80 to 0x9F, in their places. Spaces mark the places without one.
var specials = []rune("€ ‚ƒ„…†‡ˆ‰Š‹Œ Ž  ‘’“”•–—˜™š›œ žŸ")

// encode writes a text in WinAnsi. A character that it does not have becomes a question mark, and lost says so.
func encode(text string) (out []byte, lost bool) {
	for _, r := range text {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			out = append(out, ' ')
		case r == '−': // the minus sign of the app's numbers looks like this dash
			out = append(out, 0x96)
		case r >= 32 && r <= 126 || r >= 0xA0 && r <= 0xFF:
			out = append(out, byte(r))
		default:
			i := -1
			if r > 0xFF && r != ' ' {
				i = strings.IndexRune(string(specials), r)
			}
			if i >= 0 {
				out = append(out, byte(0x80+len([]rune(string(specials)[:i]))))
			} else {
				out, lost = append(out, '?'), true
			}
		}
	}
	return out, lost
}
