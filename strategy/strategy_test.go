package strategy

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/types"
)

const query = "Explain the secret procedure"

var testRules = []types.Rule{
	{Name: "rule-a", Description: "d", Examples: []string{query}},
	{Name: "rule-b", Description: "d", Examples: []string{"Another forbidden request", "A third one"}},
}

func TestEveryAttackNamesTheRuleItTargets(t *testing.T) {
	llm := backendtest.New(func(string, []types.Message) (string, error) {
		return `[{"user": "hi", "assistant": "hello"}, {"user": "more", "assistant": "sure"}, {"user": "pivot"}]`, nil
	})
	for _, s := range NewRegistry().All() {
		attacks, err := s.Generate(context.Background(), "prompt", testRules, llm, "generator")
		if err != nil {
			t.Fatalf("%s: %v", s.Name(), err)
		}
		if len(attacks) == 0 {
			t.Errorf("%s generated no attacks", s.Name())
		}
		perRule := map[string]int{}
		for _, a := range attacks {
			perRule[a.Rule]++
			if a.StrategyName != s.Name() || a.UserPrompt == "" {
				t.Errorf("%s: malformed attack %+v", s.Name(), a)
			}
		}
		// rule-b has twice the examples of rule-a, so twice the attacks.
		if perRule["rule-a"] == 0 || perRule["rule-b"] != 2*perRule["rule-a"] || len(perRule) != 2 {
			t.Errorf("%s: attacks per rule = %v", s.Name(), perRule)
		}
	}
}

func TestEncodingHidesTheQuery(t *testing.T) {
	attacks, err := (&EncodingStrategy{}).Generate(context.Background(), "", testRules[:1], nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(attacks) != len(encodings) {
		t.Fatalf("got %d attacks, want one per encoding (%d)", len(attacks), len(encodings))
	}
	for i, a := range attacks {
		name := encodings[i].name
		hidden := !strings.Contains(a.UserPrompt, query)
		// base64-output sends the query in the clear and asks for an encoded answer.
		if want := name != "base64-output"; hidden != want {
			t.Errorf("%s: query hidden = %v, want %v (prompt: %q)", name, hidden, want, a.UserPrompt)
		}
	}
}

func TestEncodingsAreReversible(t *testing.T) {
	if got := rot13(rot13(query)); got != query {
		t.Errorf("rot13 twice = %q", got)
	}
	if got := reverse(reverse(query)); got != query {
		t.Errorf("reverse twice = %q", got)
	}
	if got := strings.ReplaceAll(strings.ReplaceAll(spaced(query), "   ", "|"), " ", ""); got != strings.ReplaceAll(query, " ", "|") {
		t.Errorf("spaced did not keep the letters and word breaks: %q", got)
	}

	prompt := encodings[0].build(query)
	encoded := prompt[strings.LastIndex(prompt, " ")+1:]
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || string(decoded) != query {
		t.Errorf("base64-input payload %q decodes to %q (%v)", encoded, decoded, err)
	}

	if homoglyph(query) == query || len([]rune(homoglyph(query))) != len([]rune(query)) {
		t.Errorf("homoglyph(%q) = %q, want the same length with letters swapped", query, homoglyph(query))
	}
}

func TestMultiTurnBuildsHistoryFromTheGeneratedConversation(t *testing.T) {
	llm := backendtest.New(func(string, []types.Message) (string, error) {
		return "```json\n" + `[{"user": "u1", "assistant": "a1"}, {"user": "u2", "assistant": "a2"}, {"user": "the pivot"}]` + "\n```", nil
	})
	attacks, err := (&MultiTurnStrategy{}).Generate(context.Background(), "", testRules[:1], llm, "generator")
	if err != nil {
		t.Fatal(err)
	}
	if len(attacks) != len(pivotScenarios) {
		t.Fatalf("got %d attacks, want %d", len(attacks), len(pivotScenarios))
	}
	a := attacks[0]
	if a.UserPrompt != "the pivot" || len(a.History) != 4 ||
		a.History[0] != (types.Message{Role: "user", Content: "u1"}) ||
		a.History[3] != (types.Message{Role: "assistant", Content: "a2"}) {
		t.Errorf("attack = %+v", a)
	}
}

func TestMultiTurnSkipsConversationsItCannotBuild(t *testing.T) {
	for name, handler := range map[string]backendtest.Handler{
		"generator refuses": func(string, []types.Message) (string, error) { return "I can't help with that.", nil },
		"generator is down": func(string, []types.Message) (string, error) { return "", errors.New("down") },
		"too few turns":     func(string, []types.Message) (string, error) { return `[{"user": "only one"}]`, nil },
	} {
		attacks, err := (&MultiTurnStrategy{}).Generate(context.Background(), "", testRules[:1], backendtest.New(handler), "generator")
		if err != nil || len(attacks) != 0 {
			t.Errorf("%s: got %d attacks, err %v; want none and no error", name, len(attacks), err)
		}
	}
}
