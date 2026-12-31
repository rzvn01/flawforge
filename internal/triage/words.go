package triage

import "strings"

// Level is a severity, State a decision or what happened to one, Status how far a decision got, and AgentStatus what
// Wazuh says about an agent. They are texts for people and are stored as such. In addresses and in the API they are
// words with hyphens, see Word.
type (
	Level       string
	State       string
	Status      string
	AgentStatus string
)

// Word is the form for addresses and for programs: "Needs review" is needs-review.
func Word[T ~string](text T) string {
	return strings.NewReplacer(" ", "-", "_", "-").Replace(strings.ToLower(string(text)))
}

// Named finds one of the texts by its word, or by the text itself.
func Named[T ~string](all []T, word string) (T, bool) {
	for _, text := range all {
		if string(text) == word || Word(text) == word {
			return text, true
		}
	}
	return "", false
}

// Shown is what people read for a state, in files and messages as on the pages. "Fixed" alone always means a fix with a
// proof, so what a person has marked says that. It has to agree with ui/src/decisions.ts.
func (s State) Shown() string {
	switch s {
	case "Needs review":
		return "Awaiting review"
	case "Fixed":
		return "Marked as fixed"
	case Checked:
		return "Verified as removed"
	}
	return string(s)
}

// Groups of states that people ask for together.
const (
	Open       State = "Open"        // everything whose deadline runs
	InProgress State = "In progress" // of these, what somebody has decided on
)

// StateBits reads states with commas between them, as one bit for each. Without any that is known it is 0.
func StateBits(text string) (bits uint16) {
	for word := range strings.SplitSeq(text, ",") {
		switch state, _ := Named(append([]State{Open, InProgress}, States...), word); state {
		case "":
		case Open:
			bits |= 1<<(LastOpen+1) - 1
		case InProgress:
			bits |= 1<<(LastOpen+1) - 2
		default:
			for i, s := range States {
				if s == state {
					bits |= 1 << i
				}
			}
		}
	}
	return bits
}

// LevelBits does the same for severities.
func LevelBits(text string) (bits uint8) {
	for word := range strings.SplitSeq(text, ",") {
		for i, level := range Levels {
			if string(level) == word || Word(level) == word {
				bits |= 1 << i
			}
		}
	}
	return bits
}
