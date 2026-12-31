package text

import (
	"testing"
	"unicode/utf8"
)

func TestTruncate(t *testing.T) {
	tests := []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		{"exactly10!", 10, "exactly10!"},
		{"a longer sentence", 10, "a longe..."},
		{"🌟🌟🌟🌟🌟🌟", 5, "🌟🌟..."},
		{"🌟🌟🌟", 3, "🌟🌟🌟"},
	}
	for _, tt := range tests {
		got := Truncate(tt.in, tt.n)
		if got != tt.want {
			t.Errorf("Truncate(%q, %d) = %q, want %q", tt.in, tt.n, got, tt.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("Truncate(%q, %d) = %q, which is not valid UTF-8", tt.in, tt.n, got)
		}
	}
}

func TestOneLine(t *testing.T) {
	if got := OneLine("first\nsecond\r\n\tthird"); got != "first second third" {
		t.Errorf("OneLine = %q", got)
	}
}
