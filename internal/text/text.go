// Package text holds string helpers shared by the reports and prompts.
package text

import "strings"

// Truncate shortens s to at most n runes, ending in "..." when it cut anything.
// It counts runes, so multi-byte text is never split mid-character.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	if n <= 3 {
		return string(runes[:n])
	}
	return string(runes[:n-3]) + "..."
}

// OneLine replaces line breaks with spaces so s fits on one line of a report.
func OneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
