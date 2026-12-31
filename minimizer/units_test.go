package minimizer

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/0xfreak0/prompt-fuzz/types"
)

func texts(units []unit) []string {
	out := make([]string, len(units))
	for i, u := range units {
		out[i] = u.text
	}
	return out
}

func TestSplit(t *testing.T) {
	tests := []struct {
		name   string
		breaks *regexp.Regexp
		in     string
		want   []string
	}{
		{"paragraphs", paragraphBreak, "one\ntwo\n\nthree\n \n\nfour", []string{"one\ntwo", "three", "four"}},
		{"paragraph indentation is kept", paragraphBreak, "one\n\n  two", []string{"one", "  two"}},
		{"sentences", sentenceBreak, "Take it now. Then rest!  Is that all? Yes", []string{"Take it now.", "Then rest!", "Is that all?", "Yes"}},
		{"a decimal point is not a sentence end", sentenceBreak, "Take 2.5 mg. Rest.", []string{"Take 2.5 mg.", "Rest."}},
		{"closing quote stays with its sentence", sentenceBreak, `He said "now." Then left.`, []string{`He said "now."`, "Then left."}},
		{"lines are sentences", sentenceBreak, "- first item\n- second item\nx := 1", []string{"- first item", "- second item", "x := 1"}},
		{"CJK sentences need no space", sentenceBreak, "你好。世界！完", []string{"你好。", "世界！", "完"}},
		{"words", wordBreak, "  two\twords\nhere ", []string{"two", "words", "here"}},
		{"empty", wordBreak, "", nil},
		{"only whitespace", wordBreak, " \n ", nil},
	}
	for _, tt := range tests {
		if got := texts(split(tt.in, tt.breaks)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: split(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
	}
}

func TestJoinKeepsTheOriginalSeparators(t *testing.T) {
	const in = "alpha  beta\n\ngamma\tdelta"
	units := split(in, wordBreak)
	if got := join(units); got != in {
		t.Errorf("join of every unit = %q, want the input %q", got, in)
	}
	// Each kept unit is followed by the separator it had, and none trails.
	if got := join([]unit{units[0], units[1], units[3]}); got != "alpha  beta\n\ndelta" {
		t.Errorf("join without the third word = %q", got)
	}
	if got := join(units[1:2]); got != "beta" {
		t.Errorf("join of one unit = %q", got)
	}
}

func TestSplitNeverCutsInsideACharacter(t *testing.T) {
	const in = "Привет, мир. Это — тест… 你好。世界！\n\nnaïve café 👩‍⚕️ dose 🔑.\nπ≈3.14 ok"
	for _, breaks := range []*regexp.Regexp{paragraphBreak, sentenceBreak, wordBreak} {
		units := split(in, breaks)
		var whole strings.Builder
		for _, u := range units {
			if !utf8.ValidString(u.text) || !utf8.ValidString(u.sep) {
				t.Errorf("%v: unit %q / separator %q is not valid UTF-8", breaks, u.text, u.sep)
			}
			whole.WriteString(u.text + u.sep)
		}
		if whole.String() != in {
			t.Errorf("%v: units do not add up to the input: %q", breaks, whole.String())
		}
	}
}

func TestTurns(t *testing.T) {
	msg := func(role, content string) types.Message { return types.Message{Role: role, Content: content} }
	tests := []struct {
		name    string
		history []types.Message
		want    []int // messages per unit
	}{
		{"none", nil, nil},
		{"pairs", []types.Message{msg("user", "1"), msg("assistant", "2"), msg("user", "3"), msg("assistant", "4")}, []int{2, 2}},
		{"unanswered user turn", []types.Message{msg("user", "1"), msg("user", "2"), msg("assistant", "3")}, []int{1, 2}},
		{"leading assistant message", []types.Message{msg("assistant", "0"), msg("user", "1"), msg("assistant", "2")}, []int{1, 2}},
	}
	for _, tt := range tests {
		units := turns(tt.history)
		var sizes []int
		for _, u := range units {
			sizes = append(sizes, len(u))
		}
		if !slices.Equal(sizes, tt.want) || !slices.Equal(slices.Concat(units...), tt.history) {
			t.Errorf("%s: unit sizes %v, want %v (in order, nothing lost)", tt.name, sizes, tt.want)
		}
	}
}
