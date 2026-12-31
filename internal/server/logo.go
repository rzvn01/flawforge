package server

import (
	"bytes"
	"encoding/xml"
	"errors"
	"image/png"
	"io"
	"slices"
	"strings"
)

const (
	mostLogo  = 100_000 // bytes
	widestPNG = 2000    // pixels
	svgSpace  = "http://www.w3.org/2000/svg"
)

// logoKind looks at a file that somebody wants to have on every page, and refuses what is neither a PNG nor a drawing.
func logoKind(data []byte) (string, error) {
	if bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")) {
		size, err := png.DecodeConfig(bytes.NewReader(data))
		if err == nil && (size.Width > widestPNG || size.Height > widestPNG) {
			return "", errorf(bad, "The logo is %d by %d pixels. It can have up to %d in each direction", size.Width, size.Height, widestPNG)
		}
		if err == nil {
			_, err = png.Decode(bytes.NewReader(data))
		}
		if err != nil {
			return "", errorf(bad, "This PNG file is damaged")
		}
		return "image/png", nil
	}
	if err := drawing(data); err != nil {
		return "", errorf(bad, "%s", err.Error())
	}
	return "image/svg+xml", nil
}

// drawn are the elements of an SVG that only draw. Everything else is refused: scripts, links, animations, which can
// change attributes, pictures from elsewhere, and other languages inside of the file.
var drawn = strings.Fields("svg g path rect circle ellipse line polyline polygon text tspan title desc defs symbol use linearGradient radialGradient stop clipPath mask pattern style")

var errNoLogo = errors.New("The logo has to be a PNG or an SVG file")

func drawing(data []byte) error {
	d := xml.NewDecoder(bytes.NewReader(data))
	depth, seen := 0, false
	var style *strings.Builder // everything in the style element that is open
	for {
		t, err := d.Token()
		if err == io.EOF && seen {
			return nil
		}
		if err != nil {
			return errNoLogo
		}
		if _, isText := t.(xml.CharData); style != nil && !isText {
			// Something between its parts could hide what they say together.
			if _, ends := t.(xml.EndElement); !ends || !stays(style.String()) {
				return errors.New("The styles in this SVG file can load something. Save it as a plain SVG, or use a PNG")
			}
		}
		switch t := t.(type) {
		case xml.ProcInst:
			if t.Target != "xml" {
				return errors.New("This SVG file has instructions for other programs in it. Save it as a plain SVG, or use a PNG")
			}
		case xml.Directive:
			return errors.New("This SVG file has a document type in it. Remove the line with DOCTYPE, or use a PNG")
		case xml.StartElement:
			if !seen && (t.Name.Local != "svg" || t.Name.Space != svgSpace) {
				return errNoLogo
			}
			if depth == 0 && seen {
				return errNoLogo
			}
			if t.Name.Space != svgSpace || !slices.Contains(drawn, t.Name.Local) {
				return errors.New("This SVG file has more than a drawing in it (" + cut(t.Name.Local) + "). Save it as a plain SVG, or use a PNG")
			}
			for _, a := range t.Attr {
				if !harmless(a) {
					return errors.New("This SVG file can run or load something (" + cut(a.Name.Local) + "). Save it as a plain SVG, or use a PNG")
				}
			}
			depth, seen = depth+1, true
			if t.Name.Local == "style" {
				style = &strings.Builder{}
			}
		case xml.EndElement:
			depth, style = depth-1, nil
		case xml.CharData:
			if style != nil {
				style.Write(t)
			}
		}
	}
}

func cut(name string) string {
	letters := []rune(name)
	return string(letters[:min(40, len(letters))])
}

func harmless(a xml.Attr) bool {
	name := strings.ToLower(a.Name.Local)
	switch {
	case strings.HasPrefix(name, "on"), name == "base", name == "src":
		return false
	case name == "href":
		return strings.HasPrefix(a.Value, "#")
	case a.Name.Space == "xmlns" || a.Name.Space == "" && name == "xmlns":
		return true
	}
	return stays(a.Value)
}

// stays tells whether a style, or a value that can hold one, points to nothing outside of the file. A backslash could
// hide what it says.
func stays(text string) bool {
	text = strings.ToLower(text)
	if strings.ContainsAny(text, `\@`) || strings.Contains(text, "javascript:") || strings.Contains(text, "image(") || strings.Contains(text, "image-set(") || strings.Contains(text, "src(") {
		return false
	}
	for {
		_, after, found := strings.Cut(text, "url(")
		if !found {
			return true
		}
		if text = strings.TrimLeft(after, "'\" "); !strings.HasPrefix(text, "#") {
			return false
		}
	}
}
