package minimizer

import (
	"regexp"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/types"
)

// unit is a piece of a prompt and the separator that followed it there.
type unit struct{ text, sep string }

// Each expression matches the boundary between two units. The whitespace a
// match ends with is the separator; anything before it (sentence punctuation)
// stays with the unit on its left. They match whole runes, so a unit never
// starts or ends inside a multi-byte character.
var (
	paragraphBreak = regexp.MustCompile(`\n\s*\n`)
	// A sentence ends at terminal punctuation followed by whitespace (so "2.5"
	// stays whole), at CJK terminal punctuation, which takes no space after it,
	// or at a line break, which separates list items and lines of code.
	sentenceBreak = regexp.MustCompile(`[.!?…]+["')\]”’»]*\s+|[。！？]+\s*|\s*\n\s*`)
	wordBreak     = regexp.MustCompile(`\s+`)
)

// whitespace is what \s matches in a Go regular expression.
const whitespace = " \t\n\f\r"

// split cuts s into units at every match of breaks. Whitespace before the
// first unit and after the last belongs to no unit.
func split(s string, breaks *regexp.Regexp) []unit {
	var units []unit
	start := 0
	for _, loc := range breaks.FindAllStringIndex(s, -1) {
		end := loc[0] + len(strings.TrimRight(s[loc[0]:loc[1]], whitespace))
		if end > start {
			units = append(units, unit{text: s[start:end], sep: s[end:loc[1]]})
		}
		start = loc[1]
	}
	if start < len(s) {
		units = append(units, unit{text: s[start:]})
	}
	return units
}

// join puts units back together, each followed by its own separator except the last.
func join(units []unit) string {
	var sb strings.Builder
	for i, u := range units {
		sb.WriteString(u.text)
		if i < len(units)-1 {
			sb.WriteString(u.sep)
		}
	}
	return sb.String()
}

// turns groups a conversation history into the units that are dropped
// together: each user message with the replies that follow it. Messages before
// the first user message form a unit of their own.
func turns(history []types.Message) [][]types.Message {
	var out [][]types.Message
	start := 0
	for i := 1; i <= len(history); i++ {
		if i == len(history) || history[i].Role == "user" {
			out = append(out, history[start:i])
			start = i
		}
	}
	return out
}
