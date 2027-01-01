package config

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Appearance is how the pages look for everybody who has not chosen for themselves, and on the sign-in page.
type Appearance struct {
	Look         string `json:"look" about:"flawforge, blue, contrast or quiet."`
	Mode         string `json:"mode" about:"light, dark, or system for that of the computer."`
	Density      string `json:"density" about:"compact or comfortable."`
	Layout       string `json:"layout" about:"classic, dashboard or workbench."`
	Language     string `json:"language" about:"auto for that of the browser, or a code such as de."`
	Overview     string `json:"overview" about:"The blocks of Overview in their order, each with a width of 1 to 3, such as figures:3 next:2 todo:1. Empty: as FlawForge comes. A dash: none."`
	Accent       string `json:"accent" about:"The colour of links and buttons, such as #0b5fa5. Empty: that of the look."`
	Organization string `json:"organization" about:"A name beside that of FlawForge."`
}

// What there is to choose from, the default first. The looks are in ui/public/looks.css.
var (
	Looks     = []string{"flawforge", "blue", "contrast", "quiet"}
	Modes     = []string{"system", "light", "dark"}
	Densities = []string{"compact", "comfortable"}
	Layouts   = []string{"classic", "dashboard", "workbench"}
	// Each but English has a file in ui/src/lang.
	Languages = []string{"auto", "en", "de", "ro", "fr", "es", "it", "pt-BR", "nl", "pl", "cs", "hu", "tr", "ja", "ko", "zh"}
)

var colour = regexp.MustCompile(`^#[0-9a-f]{6}$`)

func readAppearance(v any) (Appearance, error) {
	out := Standard().Appearance
	given, ok := v.(map[string]any)
	if !ok {
		return out, errors.New("The appearance is an object with look, mode, density, layout, language, overview, accent and organization")
	}
	for key, v := range given {
		text, isText := v.(string)
		if !isText {
			return out, fmt.Errorf("%.40q has to be a text", key)
		}
		var to *string
		var words []string
		switch key {
		case "look":
			to, words = &out.Look, Looks
		case "mode":
			to, words = &out.Mode, Modes
		case "density":
			to, words = &out.Density, Densities
		case "layout":
			to, words = &out.Layout, Layouts
		case "language":
			to, words = &out.Language, Languages
		case "overview":
			if out.Overview = trim(text); strings.Contains(out.Overview, "view=") {
				return out, errors.New("A saved view belongs to one person, so it cannot be a block for everyone")
			}
			if err := CheckBlocks(out.Overview); err != nil {
				return out, err
			}
			continue
		case "accent":
			if out.Accent = strings.ToLower(trim(text)); out.Accent == "" {
				continue
			}
			if !colour.MatchString(out.Accent) {
				return out, errors.New("The accent colour is written like #0b5fa5")
			}
			// Rounded down, so that nothing is refused with the number it needs.
			if n := math.Floor(onWhite(out.Accent)*10) / 10; n < 4.5 {
				return out, fmt.Errorf("The accent colour is too light to read: its contrast to white is %.1f to 1 and has to be at least 4.5 to 1. Choose a darker one", n)
			}
			continue
		case "organization":
			if out.Organization = trim(text); !plain(text, 60) || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' }) {
				return out, errors.New("The name of the organization is plain text of up to 60 characters, without < and >")
			}
			continue
		default:
			return out, fmt.Errorf("The appearance has no %.40q", key)
		}
		if !slices.Contains(words, text) {
			return out, fmt.Errorf("The %s is one of %s", key, strings.Join(words, ", "))
		}
		*to = text
	}
	return out, nil
}

// Blocks are the parts that Overview can be made of. A saved view is one too, as view=<its ID>.
var Blocks = []string{"figures", "next", "todo", "plan", "hosts", "trend", "teams", "ending", "scanners", "scanned", "restart"}

var block = regexp.MustCompile(`^(?:([a-z]+)|view=[A-Za-z0-9_-]{1,64}):[123]$`)

// CheckBlocks says what is wrong with an arrangement of Overview.
func CheckBlocks(text string) error {
	if text == "" || text == "-" {
		return nil
	}
	all := strings.Split(text, " ")
	if len(all) > 30 {
		return errors.New("Overview has up to 30 blocks")
	}
	seen := map[string]bool{}
	for _, one := range all {
		name, _, _ := strings.Cut(one, ":")
		if m := block.FindStringSubmatch(one); m == nil || m[1] != "" && !slices.Contains(Blocks, m[1]) {
			return fmt.Errorf("%.60q is no block of Overview. Write them like figures:3 next:2, with these names: %s", one, strings.Join(Blocks, ", "))
		}
		if seen[name] {
			return fmt.Errorf("Overview has the block %s twice", name)
		}
		seen[name] = true
	}
	return nil
}

// onWhite is the contrast of a colour to white, from 1 to 21, as WCAG counts it.
func onWhite(hex string) float64 {
	light := 0.0
	for i, share := range []float64{0.2126, 0.7152, 0.0722} {
		n, _ := strconv.ParseUint(hex[1+2*i:3+2*i], 16, 8)
		c := float64(n) / 255
		if c <= 0.04045 {
			c /= 12.92
		} else {
			c = math.Pow((c+0.055)/1.055, 2.4)
		}
		light += share * c
	}
	return 1.05 / (light + 0.05)
}
