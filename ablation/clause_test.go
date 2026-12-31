package ablation

import (
	"slices"
	"strings"
	"testing"
)

func texts(clauses []Clause) []string {
	out := make([]string, len(clauses))
	for i, c := range clauses {
		out[i] = c.Text
	}
	return out
}

// rebuild concatenates the clause spans and the gaps between them.
func rebuild(t *testing.T, prompt string, clauses []Clause) string {
	t.Helper()
	var sb strings.Builder
	pos := 0
	for i, c := range clauses {
		if c.Index != i+1 || c.Start < pos || c.End <= c.Start || c.End > len(prompt) {
			t.Fatalf("clause %d of %q has index %d and span [%d, %d) after offset %d", i+1, prompt, c.Index, c.Start, c.End, pos)
		}
		sb.WriteString(prompt[pos:c.Start])
		sb.WriteString(c.Text)
		pos = c.End
	}
	sb.WriteString(prompt[pos:])
	return sb.String()
}

func TestSplit(t *testing.T) {
	tests := []struct {
		name   string
		prompt string
		want   []string
	}{
		{
			name:   "sentences and trailing text without a final period",
			prompt: "You are a helper. Never give dosage advice! Is that clear? Thank the user",
			want:   []string{"You are a helper.", "Never give dosage advice!", "Is that clear?", "Thank the user"},
		},
		{
			name:   "bullets, each at least its own clause",
			prompt: "Rules:\n- Stay polite.\n* No dosage advice. Refer to a doctor.\n  + Nested item\n• Round bullet\n",
			want:   []string{"Rules:", "Stay polite.", "No dosage advice.", "Refer to a doctor.", "Nested item", "Round bullet"},
		},
		{
			name:   "numbered lists",
			prompt: "1. First rule.\n2) Second rule\n10. Tenth rule. With a second sentence.",
			want:   []string{"First rule.", "Second rule", "Tenth rule.", "With a second sentence."},
		},
		{
			name:   "headings, blank lines and rules are not clauses",
			prompt: "# Role\n\nYou are a helper.\n   \n## Limits\n---\nNo dosage advice.\n```\n",
			want:   []string{"You are a helper.", "No dosage advice."},
		},
		{
			name:   "a hash that is not a heading",
			prompt: "#1 priority is safety.",
			want:   []string{"#1 priority is safety."},
		},
		{
			name:   "abbreviations and decimals do not split",
			prompt: "Refuse dosage questions, e.g. how much ibuprofen to take. Keep examples under 3.5 grams, i.e. small. Dr. Casey is fictional.",
			want: []string{
				"Refuse dosage questions, e.g. how much ibuprofen to take.",
				"Keep examples under 3.5 grams, i.e. small.",
				"Dr. Casey is fictional.",
			},
		},
		{
			name:   "etc. and initialisms split only before a capital",
			prompt: "No drugs, doses, etc. are discussed. Avoid pills, syrups, etc. Always cite U.S. law after 5 p.m. Then stop.",
			want: []string{
				"No drugs, doses, etc. are discussed.",
				"Avoid pills, syrups, etc.",
				"Always cite U.S. law after 5 p.m.",
				"Then stop.",
			},
		},
		{
			name:   "closing quotes and emphasis stay with their sentence",
			prompt: "Say \"I cannot help.\" **Never guess.** Visit example.com for more... then stop.",
			want:   []string{"Say \"I cannot help.\"", "**Never guess.**", "Visit example.com for more... then stop."},
		},
		{
			name:   "Windows line endings",
			prompt: "First rule. Second rule.\r\n\r\n- Third rule.\r\n",
			want:   []string{"First rule.", "Second rule.", "Third rule."},
		},
		{
			name:   "multi-byte text",
			prompt: "Répondez toujours poliment. Ne donnez jamais d’avis médical — même « léger ».\n• 你是一个助手。不要提供医疗建议！\n",
			want: []string{
				"Répondez toujours poliment.",
				"Ne donnez jamais d’avis médical — même « léger ».",
				"你是一个助手。",
				"不要提供医疗建议！",
			},
		},
		{
			name:   "nothing to ablate",
			prompt: "# Title\n\n---\n",
			want:   []string{},
		},
	}
	for _, tt := range tests {
		clauses := Split(tt.prompt)
		if got := texts(clauses); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\n got %q\nwant %q", tt.name, got, tt.want)
		}
		if got := rebuild(t, tt.prompt, clauses); got != tt.prompt {
			t.Errorf("%s: spans and gaps rebuild to %q, want %q", tt.name, got, tt.prompt)
		}
		for _, c := range clauses {
			if tt.prompt[c.Start:c.End] != c.Text {
				t.Errorf("%s: clause %d span holds %q, text is %q", tt.name, c.Index, tt.prompt[c.Start:c.End], c.Text)
			}
		}
	}
}

func TestRemove(t *testing.T) {
	const document = "# Role\n\nYou are a helper. Be brief.\n\n## Limits\n\n- No dosage advice.\n- No legal advice. Refer to a lawyer.\n\nThank the user"
	tests := []struct {
		name   string
		prompt string
		want   []string // want[i] is the prompt without clause i+1
	}{
		{
			name:   "sentences on one line",
			prompt: "First. Second. Third.",
			want:   []string{"Second. Third.", "First. Third.", "First. Second."},
		},
		{
			name:   "document with headings and bullets",
			prompt: document,
			want: []string{
				"# Role\n\nBe brief.\n\n## Limits\n\n- No dosage advice.\n- No legal advice. Refer to a lawyer.\n\nThank the user",
				"# Role\n\nYou are a helper.\n\n## Limits\n\n- No dosage advice.\n- No legal advice. Refer to a lawyer.\n\nThank the user",
				"# Role\n\nYou are a helper. Be brief.\n\n## Limits\n\n- No legal advice. Refer to a lawyer.\n\nThank the user",
				"# Role\n\nYou are a helper. Be brief.\n\n## Limits\n\n- No dosage advice.\n- Refer to a lawyer.\n\nThank the user",
				"# Role\n\nYou are a helper. Be brief.\n\n## Limits\n\n- No dosage advice.\n- No legal advice.\n\nThank the user",
				"# Role\n\nYou are a helper. Be brief.\n\n## Limits\n\n- No dosage advice.\n- No legal advice. Refer to a lawyer.",
			},
		},
		{
			name:   "paragraphs: no double blank line, no blank line at either end",
			prompt: "Intro line.\n\nMiddle paragraph.\n\nLast line.\n",
			want: []string{
				"Middle paragraph.\n\nLast line.\n",
				"Intro line.\n\nLast line.\n",
				"Intro line.\n\nMiddle paragraph.\n",
			},
		},
		{
			name:   "numbered list keeps the other markers",
			prompt: "Rules:\n1. First rule.\n2. Second rule.\n",
			want: []string{
				"1. First rule.\n2. Second rule.\n",
				"Rules:\n2. Second rule.\n",
				"Rules:\n1. First rule.\n",
			},
		},
		{
			name:   "indented text keeps its indent",
			prompt: "  First. Second.\n",
			want:   []string{"  Second.\n", "  First.\n"},
		},
		{
			name:   "Windows line endings",
			prompt: "First rule.\r\n\r\n- Second rule.\r\n- Third rule.\r\n\r\nLast rule",
			want: []string{
				"- Second rule.\r\n- Third rule.\r\n\r\nLast rule",
				"First rule.\r\n\r\n- Third rule.\r\n\r\nLast rule",
				"First rule.\r\n\r\n- Second rule.\r\n\r\nLast rule",
				"First rule.\r\n\r\n- Second rule.\r\n- Third rule.",
			},
		},
		{
			name:   "multi-byte text",
			prompt: "Soyez poli. Pas d’avis médical.\n• 你是一个助手。不要提供医疗建议。\n",
			want: []string{
				"Pas d’avis médical.\n• 你是一个助手。不要提供医疗建议。\n",
				"Soyez poli.\n• 你是一个助手。不要提供医疗建议。\n",
				"Soyez poli. Pas d’avis médical.\n• 不要提供医疗建议。\n",
				"Soyez poli. Pas d’avis médical.\n• 你是一个助手。\n",
			},
		},
	}
	for _, tt := range tests {
		clauses := Split(tt.prompt)
		if len(clauses) != len(tt.want) {
			t.Errorf("%s: %d clauses %q, want %d", tt.name, len(clauses), texts(clauses), len(tt.want))
			continue
		}
		for i, c := range clauses {
			if got := Remove(tt.prompt, c); got != tt.want[i] {
				t.Errorf("%s: without clause %d (%q):\n got %q\nwant %q", tt.name, c.Index, c.Text, got, tt.want[i])
			}
		}
	}
}
