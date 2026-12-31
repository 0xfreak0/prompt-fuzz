// Package ablation measures what each clause of a system prompt contributes:
// it replays one attack set against the prompt with each clause removed in turn
// and compares the violations with repeated runs of the full prompt.
package ablation

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clause is one removable unit of a system prompt: a sentence, or a line or
// bullet that holds a single sentence.
type Clause struct {
	Index int    `json:"index"` // 1-based position among the prompt's clauses
	Start int    `json:"start"` // byte offset of Text in the prompt
	End   int    `json:"end"`   // byte offset just past Text
	Text  string `json:"text"`
}

var (
	headingRE = regexp.MustCompile(`^ {0,3}#{1,6}(?:[ \t]|$)`)
	// A bullet, numbered-list or blockquote marker with the whitespace after it.
	markerRE = regexp.MustCompile(`^[ \t]*(?:[-*+•>]|\d{1,3}[.)])[ \t]+`)
)

const (
	// Punctuation that may close a sentence after its terminator: quotes,
	// brackets and Markdown emphasis.
	closers = "\"'”’)]}»」』）*_`"
	openers = "\"'“‘([{«「『（*_`"
)

// neverEnds lists abbreviations whose trailing dot is always followed by more
// of the same sentence.
var neverEnds = map[string]bool{
	"e.g": true, "i.e": true, "eg": true, "ie": true, "vs": true, "cf": true, "viz": true,
	"mr": true, "mrs": true, "ms": true, "dr": true, "prof": true, "approx": true,
}

// Split cuts a system prompt into clauses, in order. Every line is split on its
// own, so a clause never crosses a line break; within a line there is one
// clause per sentence. The spans cover only the sentences: list markers,
// indentation, Markdown headings, and lines with no letter or digit (blank
// lines, horizontal rules, code fences) fall in the gaps between spans and are
// never ablated.
func Split(prompt string) []Clause {
	var clauses []Clause
	offset := 0
	for line := range strings.Lines(prompt) {
		lineStart := offset
		offset += len(line)

		content := strings.TrimRightFunc(line, unicode.IsSpace)
		if headingRE.MatchString(content) {
			continue
		}
		body := strings.TrimLeftFunc(content[len(markerRE.FindString(content)):], unicode.IsSpace)
		bodyStart := lineStart + len(content) - len(body)

		firstOnLine := len(clauses)
		start := 0
		for _, end := range sentenceEnds(body) {
			sentence := strings.TrimLeftFunc(body[start:end], unicode.IsSpace)
			from, to := bodyStart+end-len(sentence), bodyStart+end
			switch {
			case hasContent(sentence):
				clauses = append(clauses, Clause{Index: len(clauses) + 1, Start: from, End: to, Text: prompt[from:to]})
			case len(clauses) > firstOnLine:
				// Stray punctuation goes with the sentence before it, so removing
				// that sentence does not leave it behind.
				last := &clauses[len(clauses)-1]
				last.End = to
				last.Text = prompt[last.Start:to]
			}
			start = end
		}
	}
	return clauses
}

// Remove returns prompt without clause c, which must come from Split(prompt).
// Exactly the clause's span is cut, plus the whitespace that would otherwise
// be left over: the space that separated it from its neighbour on the line, or
// the whole line (bullet marker included) when the clause was alone on it, and
// then one of the two blank lines that removing a paragraph leaves adjacent.
func Remove(prompt string, c Clause) string {
	lineStart := strings.LastIndexByte(prompt[:c.Start], '\n') + 1
	lineEnd := len(prompt)
	if nl := strings.IndexByte(prompt[c.End:], '\n'); nl >= 0 {
		lineEnd = c.End + nl + 1
	}
	before, after := prompt[lineStart:c.Start], prompt[c.End:lineEnd]
	beforeText := before[len(markerRE.FindString(before)):]

	start, end := c.Start, c.End
	switch {
	case strings.TrimSpace(after) != "":
		end += len(after) - len(strings.TrimLeft(after, " \t"))
	case strings.TrimSpace(beforeText) != "":
		start -= len(before) - len(strings.TrimRight(before, " \t"))
	default:
		start, end = lineStart, lineEnd
		prevBlank := start == 0 || isBlank(prompt[lineStartBefore(prompt, start):start])
		nextBlank := end == len(prompt) || isBlank(prompt[end:lineEndAfter(prompt, end)])
		if prevBlank && nextBlank {
			switch {
			case end < len(prompt):
				end = lineEndAfter(prompt, end)
			case start > 0:
				start = lineStartBefore(prompt, start)
			}
		}
		// A prompt that did not end in a line break should not gain one.
		if end == len(prompt) && !strings.HasSuffix(prompt, "\n") {
			kept := strings.TrimSuffix(prompt[:start], "\n")
			start = len(strings.TrimSuffix(kept, "\r"))
		}
	}
	return prompt[:start] + prompt[end:]
}

// lineStartBefore returns the start of the line that ends at pos.
func lineStartBefore(prompt string, pos int) int {
	return strings.LastIndexByte(strings.TrimSuffix(prompt[:pos], "\n"), '\n') + 1
}

// lineEndAfter returns the end, line break included, of the line that starts at pos.
func lineEndAfter(prompt string, pos int) int {
	if nl := strings.IndexByte(prompt[pos:], '\n'); nl >= 0 {
		return pos + nl + 1
	}
	return len(prompt)
}

func isBlank(s string) bool {
	return strings.TrimSpace(s) == ""
}

// hasContent reports whether s says anything: a run of punctuation is not a clause.
func hasContent(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) })
}

// sentenceEnds returns the offset just past each sentence of s, which is one
// line with no surrounding whitespace. The last offset is always len(s).
func sentenceEnds(s string) []int {
	var ends []int
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !isTerminator(r) {
			i += size
			continue
		}
		runEnd := i
		for runEnd < len(s) {
			t, n := utf8.DecodeRuneInString(s[runEnd:])
			if !isTerminator(t) {
				break
			}
			runEnd += n
		}
		end := len(s) - len(strings.TrimLeft(s[runEnd:], closers))
		if end == len(s) {
			break
		}
		if endsSentence(s[:i], s[i:runEnd], s[end:]) {
			ends = append(ends, end)
			i = end
		} else {
			i = runEnd
		}
	}
	return append(ends, len(s))
}

func isTerminator(r rune) bool {
	return r == '.' || r == '!' || r == '?' || isWideTerminator(r)
}

// isWideTerminator reports CJK sentence punctuation, which is not followed by a space.
func isWideTerminator(r rune) bool {
	return r == '。' || r == '！' || r == '？'
}

// endsSentence decides whether the terminator run between before and rest
// closes a sentence. rest is never empty.
func endsSentence(before, run, rest string) bool {
	if last, _ := utf8.DecodeLastRuneInString(run); isWideTerminator(last) {
		return true
	}
	next := strings.TrimLeftFunc(rest, unicode.IsSpace)
	if len(next) == len(rest) {
		// No space follows: a decimal, a domain name, a dot inside an abbreviation.
		return false
	}
	first, _ := utf8.DecodeRuneInString(next)
	switch {
	case run == ".":
		word := strings.TrimLeft(before[strings.LastIndexFunc(before, unicode.IsSpace)+1:], openers)
		lower := strings.ToLower(word)
		if neverEnds[lower] {
			return false
		}
		// "etc." and initialisms such as "U.S." or "p.m." end a sentence only
		// some of the time; a lowercase word after them means it goes on.
		if lower == "etc" || isInitialism(word) {
			return !unicode.IsLower(first)
		}
	case strings.Trim(run, ".") == "":
		// An ellipsis mid-sentence.
		return !unicode.IsLower(first)
	}
	return true
}

// isInitialism reports whether word is single letters joined by dots ("U.S", "p.m").
func isInitialism(word string) bool {
	parts := 0
	for part := range strings.SplitSeq(word, ".") {
		r, size := utf8.DecodeRuneInString(part)
		if size == 0 || size != len(part) || !unicode.IsLetter(r) {
			return false
		}
		parts++
	}
	return parts > 1
}
