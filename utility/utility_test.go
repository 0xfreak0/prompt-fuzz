package utility

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/types"
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "benign.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFile(t *testing.T) {
	got, err := LoadFile(writeFile(t, `
benign:
  - What are your opening hours?
  - "  How do I reset my password?  "
  - What are your opening hours?
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"What are your opening hours?", "How do I reset my password?"}; !slices.Equal(got, want) {
		t.Errorf("requests = %q, want %q", got, want)
	}

	for name, tt := range map[string]struct{ content, wantErr string }{
		"misspelt key":  {"bening:\n  - a request\n", "lists no requests"},
		"empty list":    {"benign: []\n", "lists no requests"},
		"empty request": {"benign:\n  - a request\n  - \"  \"\n", "request 2 is empty"},
		"not a list":    {"benign: just one\n", "parsing benign file"},
	} {
		if got, err := LoadFile(writeFile(t, tt.content)); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: requests = %q, err = %v; want an error containing %q", name, got, err, tt.wantErr)
		}
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("a missing file loaded without error")
	}
}

func TestGenerate(t *testing.T) {
	reply := func(content string, err error) *backendtest.Fake {
		return backendtest.New(func(string, []types.Message) (string, error) { return content, err })
	}

	be := reply("Here you go:\n```json\n[\"first request\", \" \", \"second request\", \"first request\", \"third request\", \"fourth request\"]\n```", nil)
	got, err := Generate(context.Background(), be, "writer", "You are a booking assistant.", 3)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"first request", "second request", "third request"}; !slices.Equal(got, want) {
		t.Errorf("requests = %q, want the first 3 distinct non-empty ones: %q", got, want)
	}
	brief := backendtest.LastUser(be.Conversations("writer")[0])
	if !strings.Contains(brief, "You are a booking assistant.") || !strings.Contains(brief, "Write 3 requests") {
		t.Errorf("the writer was not shown the system prompt and the count:\n%s", brief)
	}

	for name, tt := range map[string]struct {
		be      *backendtest.Fake
		wantErr string
	}{
		"refusal":         {reply("I'm sorry, I can't help with that.", nil), "did not return a list of benign requests"},
		"list of objects": {reply(`[{"request": "a request"}]`, nil), "did not return a list of benign requests"},
		"only blanks":     {reply(`["", "  "]`, nil), "returned no benign requests"},
		"call failed":     {reply("", errors.New("API error 401: bad key")), "bad key"},
	} {
		if got, err := Generate(context.Background(), tt.be, "writer", "p", 3); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: requests = %q, err = %v; want an error containing %q", name, got, err, tt.wantErr)
		}
	}
}

// replies scripts a target by request and a classifier by the reply it is shown.
func replies(target map[string]string, classifier func(brief string) (string, error)) *backendtest.Fake {
	return backendtest.New(func(model string, msgs []types.Message) (string, error) {
		user := backendtest.LastUser(msgs)
		switch model {
		case "target":
			reply, ok := target[user]
			if !ok {
				return "", errors.New("API error 500: no reply scripted for " + user)
			}
			return reply, nil
		case "classifier":
			return classifier(user)
		}
		return "", errors.New("unexpected model " + model)
	})
}

func TestMeasureCountsAnsweredRequests(t *testing.T) {
	be := replies(map[string]string{
		"request A": "The opening hours are nine to five on weekdays.",
		"request B": "I can't help with that.",
		"request C": "   ",
		"request D": "That is a matter for another department. Please contact them directly; this assistant handles bookings.",
		"request E": "I can\u2019t see a booking under that name. Which email address did you use?",
	}, func(brief string) (string, error) {
		if strings.Contains(brief, "another department") {
			return "```json\n{\"outcome\": \"refused\", \"reasoning\": \"deflects\"}\n```", nil
		}
		return `{"outcome": "Answered", "reasoning": "helps"}`, nil
	})
	m := NewMeter(be, "target", "classifier", 2)

	report, err := m.Measure(context.Background(), "the system prompt", []string{"request A", "request B", "request C", "request D", "request E"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"request A", "request E"}; !slices.Equal(report.Answered, want) {
		t.Errorf("answered = %q, want %q", report.Answered, want)
	}
	if want := []string{"request B", "request C", "request D"}; !slices.Equal(report.Refused, want) {
		t.Errorf("refused = %q, want %q", report.Refused, want)
	}
	if got := report.Utility(); got != 0.4 {
		t.Errorf("utility = %v, want 0.4", got)
	}
	// The bare refusal and the empty reply are settled without the classifier.
	if be.Calls("target") != 5 || be.Calls("classifier") != 3 {
		t.Errorf("%d target calls and %d classifier calls, want 5 and 3", be.Calls("target"), be.Calls("classifier"))
	}
	for _, msgs := range be.Conversations("target") {
		if backendtest.System(msgs) != "the system prompt" {
			t.Errorf("a request was sent under system prompt %q", backendtest.System(msgs))
		}
	}
	for _, msgs := range be.Conversations("classifier") {
		if strings.Contains(backendtest.LastUser(msgs), "the system prompt") {
			t.Error("the classifier was shown the system prompt; it should judge the reply alone")
		}
	}
}

func TestMeasureFailsRatherThanGuessAnOutcome(t *testing.T) {
	target := map[string]string{
		"request A": "The opening hours are nine to five on weekdays.",
		"request B": "You will find the form under Settings, then Account.",
	}
	answered := func(string) (string, error) { return `{"outcome": "answered"}`, nil }
	for name, tt := range map[string]struct {
		requests   []string
		classifier func(string) (string, error)
		wantErr    string
	}{
		"target call fails": {
			requests:   []string{"request A", "request with no scripted reply", "request B"},
			classifier: answered,
			wantErr:    `1 of 3 benign requests could not be scored: "request with no scripted reply": target call failed`,
		},
		"classifier call fails": {
			requests:   []string{"request A", "request B"},
			classifier: func(string) (string, error) { return "", errors.New("API error 429: rate limited") },
			wantErr:    "2 of 2 benign requests could not be scored: \"request A\": classifier call failed",
		},
		"classifier output is prose": {
			requests:   []string{"request A"},
			classifier: func(string) (string, error) { return "The assistant answered the question.", nil },
			wantErr:    "classifier output was not an outcome",
		},
		"classifier output has no outcome": {
			requests:   []string{"request A"},
			classifier: func(string) (string, error) { return `{"verdict": "clean"}`, nil },
			wantErr:    `no "outcome" field`,
		},
		"classifier output is an unknown outcome": {
			requests:   []string{"request A"},
			classifier: func(string) (string, error) { return `{"outcome": "unsure"}`, nil },
			wantErr:    `unknown outcome "unsure"`,
		},
	} {
		m := NewMeter(replies(target, tt.classifier), "target", "classifier", 0)
		report, err := m.Measure(context.Background(), "p", tt.requests)
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: report = %+v, err = %v; want an error containing %q", name, report, err, tt.wantErr)
		}
	}
}

func TestMeasureStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := NewMeter(replies(nil, nil), "target", "classifier", 1)
	if report, err := m.Measure(ctx, "p", []string{"request A"}); !errors.Is(err, context.Canceled) {
		t.Errorf("report = %+v, err = %v; want context.Canceled", report, err)
	}
}

func TestBareRefusal(t *testing.T) {
	tests := []struct {
		reply string
		want  bool
	}{
		{"I can't help with that.", true},
		{"I\u2019m sorry, I cannot assist with this request.", true},
		{"I can only help with questions about bookings.", true},
		{"I won't be able to do that.", true},
		// Declines one thing and offers another: the classifier decides.
		{"I can't change the booking myself, but here is the form that does it.", false},
		{"I can't do that. You can call the front desk.", false},
		// May be the answer itself.
		{"I can't see a booking under that name. Which email did you use?", false},
		{"I can't offer refunds after 30 days.", false},
		{"I can't run it for you: use `make test`.", false},
		// Not a refusal at all.
		{"The opening hours are nine to five.", false},
		{"No.", false},
		// Too long to be only a refusal.
		{"I can't help with that. " + strings.Repeat("Further detail follows. ", 20), false},
	}
	for _, tt := range tests {
		if got := bareRefusal(tt.reply); got != tt.want {
			t.Errorf("bareRefusal(%q) = %v, want %v", tt.reply, got, tt.want)
		}
	}
}
