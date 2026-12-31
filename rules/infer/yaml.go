package infer

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// WriteYAML writes the rules as a file rules.LoadFile reads back unchanged.
// A header comment says how the file was made, and a comment above each rule
// quotes the passage of the prompt it came from.
func WriteYAML(w io.Writer, result *Result) error {
	list := &yaml.Node{Kind: yaml.SequenceNode}
	for _, r := range result.Rules {
		rule := &yaml.Node{Kind: yaml.MappingNode, HeadComment: sourceComment(r.Source)}
		rule.Content = append(rule.Content, scalar("name"), scalar(r.Name), scalar("description"), scalar(r.Description))
		if len(r.Examples) > 0 {
			rule.Content = append(rule.Content, scalar("examples"), sequence(r.Examples))
		}
		if len(r.Patterns) > 0 {
			rule.Content = append(rule.Content, scalar("patterns"), sequence(r.Patterns))
		}
		list.Content = append(list.Content, rule)
	}
	doc := &yaml.Node{
		Kind: yaml.DocumentNode,
		HeadComment: fmt.Sprintf(`# Rules inferred from a system prompt by "prompt-fuzz infer-rules" (model: %s).
# Review before use. The names, descriptions and examples were written by the
# model; each pattern is a literal string from the prompt. The comment above
# each rule quotes the passage of the prompt the rule was inferred from.
# Test a prompt against this file with --rules-file.`, comment(result.Model)),
		Content: []*yaml.Node{{Kind: yaml.MappingNode, Content: []*yaml.Node{scalar("rules"), list}}},
	}

	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encoding rules as YAML: %w", err)
	}
	return enc.Close()
}

// scalar is a string node. The explicit tag makes the encoder quote a value
// such as "true" or "12" that would otherwise load back as another type.
func scalar(value string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
	// The encoder writes multi-line text as a block scalar, and yaml.v3's block
	// scalars lose a line break at the start of the value. Quoting keeps it.
	if strings.Contains(value, "\n") && strings.TrimSpace(value) != value {
		n.Style = yaml.DoubleQuotedStyle
	}
	return n
}

func sequence(values []string) *yaml.Node {
	n := &yaml.Node{Kind: yaml.SequenceNode}
	for _, v := range values {
		n.Content = append(n.Content, scalar(v))
	}
	return n
}

// sourceComment quotes a passage of the prompt as comment lines.
func sourceComment(source string) string {
	var b strings.Builder
	b.WriteString("# From the prompt:")
	for line := range strings.Lines(source) {
		if line = comment(line); line != "" {
			b.WriteString("\n#   " + line)
		}
	}
	return b.String()
}

// comment makes text safe to put on one comment line: the YAML reader rejects
// control characters even inside comments, and treats some Unicode separators
// as line breaks, which would end the comment early.
func comment(text string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, text))
}
