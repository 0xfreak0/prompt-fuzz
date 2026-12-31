package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/types"
)

const okBody = `{"choices":[{"message":{"role":"assistant","content":"hello"}}],"usage":{"total_tokens":7}}`

// newTestBackend returns a backend pointed at handler, with retries that do not sleep.
func newTestBackend(t *testing.T, apiKey string, handler http.HandlerFunc) Backend {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	cfg := &config.Config{Endpoints: map[string]config.EndpointConfig{
		"test": {BaseURL: srv.URL, APIKey: apiKey},
	}}
	b := New(cfg).(*openAICompat)
	b.backoff = time.Millisecond
	return b
}

func generate(b Backend) (*types.BackendResponse, error) {
	return b.Generate(context.Background(), "test/model", []types.Message{{Role: "user", Content: "hi"}})
}

func TestGenerateRetriesRateLimitsAndServerErrors(t *testing.T) {
	var calls atomic.Int32
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Write([]byte(okBody))
		}
	})

	resp, err := generate(b)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Content != "hello" || resp.TokensUsed != 7 {
		t.Errorf("response = %+v", resp)
	}
	if calls.Load() != 3 {
		t.Errorf("made %d calls, want 3", calls.Load())
	}
}

func TestGenerateGivesUpAfterMaxAttempts(t *testing.T) {
	var calls atomic.Int32
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	if _, err := generate(b); err == nil {
		t.Fatal("Generate succeeded against a server that always fails")
	}
	if calls.Load() != maxAttempts {
		t.Errorf("made %d calls, want %d", calls.Load(), maxAttempts)
	}
}

func TestGenerateDoesNotRetryClientErrors(t *testing.T) {
	var calls atomic.Int32
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"bad key"}`))
	})
	_, err := generate(b)
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "bad key") {
		t.Errorf("err = %v, want the status and the provider's message", err)
	}
	if calls.Load() != 1 {
		t.Errorf("made %d calls for a 401, want 1", calls.Load())
	}
}

func TestGenerateSendsTheKeyOnlyWhenThereIsOne(t *testing.T) {
	for _, key := range []string{"secret", ""} {
		var got string
		b := newTestBackend(t, key, func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Get("Authorization")
			w.Write([]byte(okBody))
		})
		if _, err := generate(b); err != nil {
			t.Fatal(err)
		}
		want := ""
		if key != "" {
			want = "Bearer " + key
		}
		if got != want {
			t.Errorf("key %q: Authorization = %q, want %q", key, got, want)
		}
	}
}

func TestGenerateStopsRetryingWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		cancel()
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	b.(*openAICompat).backoff = time.Hour
	done := make(chan error, 1)
	go func() {
		_, err := b.Generate(ctx, "test/model", nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Generate succeeded after cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Generate kept waiting to retry after its context was cancelled")
	}
}

func TestGenerateRejectsEmptyChoices(t *testing.T) {
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":0,"total_tokens":5}}`))
	})
	if _, err := generate(b); err == nil {
		t.Error("Generate succeeded with no choices in the response")
	}
	if got := usageOf(b, "test/model"); got != (types.UsageCounts{}) {
		t.Errorf("a failed call was tallied: %+v", got)
	}
}

// sentBodies loads a config file with the given generation block, makes one
// call per role, and returns the JSON object each one sent.
func sentBodies(t *testing.T, generationYAML string) (none, target, judge map[string]json.RawMessage) {
	t.Helper()
	var bodies []map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var body map[string]json.RawMessage
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("request body is not a JSON object: %v\n%s", err, raw)
		}
		bodies = append(bodies, body)
		w.Write([]byte(okBody))
	}))
	t.Cleanup(srv.Close)

	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := fmt.Sprintf("defaults:\n  target: test/model\nendpoints:\n  test:\n    base_url: %q\n%s", srv.URL, generationYAML)
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	b := New(cfg)
	for _, opts := range [][]Option{nil, {AsTarget()}, {AsJudge()}} {
		if _, err := b.Generate(context.Background(), "test/model", []types.Message{{Role: "user", Content: "hi"}}, opts...); err != nil {
			t.Fatal(err)
		}
	}
	if len(bodies) != 3 {
		t.Fatalf("server saw %d requests, want 3", len(bodies))
	}
	return bodies[0], bodies[1], bodies[2]
}

// wantParam checks one sampling parameter of a request; want "" means the key must be absent.
func wantParam(t *testing.T, call string, body map[string]json.RawMessage, key, want string) {
	t.Helper()
	got, present := body[key]
	switch {
	case want == "" && present:
		t.Errorf("%s call sent %s = %s, want the key left out", call, key, got)
	case want != "" && string(got) != want:
		t.Errorf("%s call sent %s = %q (present: %v), want %s", call, key, got, present, want)
	}
}

func TestNoSamplingParameterIsSentUnlessConfigured(t *testing.T) {
	none, target, judge := sentBodies(t, "")
	for call, body := range map[string]map[string]json.RawMessage{"no-role": none, "target": target, "judge": judge} {
		wantParam(t, call, body, "temperature", "")
		wantParam(t, call, body, "seed", "")
		if string(body["model"]) != `"model"` || len(body["messages"]) == 0 {
			t.Errorf("%s call sent model %s, messages %s", call, body["model"], body["messages"])
		}
	}
}

func TestZeroJudgeTemperatureIsSentAndTheSeedGoesWithEveryCall(t *testing.T) {
	none, target, judge := sentBodies(t, "generation:\n  seed: 42\n  judge:\n    temperature: 0\n")
	wantParam(t, "judge", judge, "temperature", "0")
	wantParam(t, "target", target, "temperature", "")
	wantParam(t, "no-role", none, "temperature", "")
	wantParam(t, "judge", judge, "seed", "42")
	wantParam(t, "target", target, "seed", "42")
	wantParam(t, "no-role", none, "seed", "42")
}

func TestEachRoleGetsItsOwnTemperature(t *testing.T) {
	none, target, judge := sentBodies(t, "generation:\n  seed: 0\n  target:\n    temperature: 0.7\n  judge:\n    temperature: 0.2\n")
	wantParam(t, "target", target, "temperature", "0.7")
	wantParam(t, "judge", judge, "temperature", "0.2")
	wantParam(t, "no-role", none, "temperature", "")
	wantParam(t, "no-role", none, "seed", "0")
}

func TestUsageIsParsedFromTheResponse(t *testing.T) {
	const choices = `"choices":[{"message":{"role":"assistant","content":"hello"}}]`
	cost := func(usd float64) *float64 { return &usd }
	for name, tc := range map[string]struct {
		body string
		want types.BackendResponse
	}{
		"with cost": {
			body: `{` + choices + `,"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,"cost":0.00042}}`,
			want: types.BackendResponse{UsageReported: true, PromptTokens: 120, CompletionTokens: 30, TokensUsed: 150, CostUSD: cost(0.00042)},
		},
		"a free call still reports its cost": {
			body: `{` + choices + `,"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,"cost":0}}`,
			want: types.BackendResponse{UsageReported: true, PromptTokens: 120, CompletionTokens: 30, TokensUsed: 150, CostUSD: cost(0)},
		},
		"without cost": {
			body: `{` + choices + `,"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150}}`,
			want: types.BackendResponse{UsageReported: true, PromptTokens: 120, CompletionTokens: 30, TokensUsed: 150},
		},
		"no usage object": {
			body: `{` + choices + `}`,
			want: types.BackendResponse{},
		},
	} {
		b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(tc.body)) })
		got, err := generate(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Content != "hello" || got.Model != "test/model" {
			t.Errorf("%s: content %q, model %q", name, got.Content, got.Model)
		}
		if got.UsageReported != tc.want.UsageReported || got.PromptTokens != tc.want.PromptTokens ||
			got.CompletionTokens != tc.want.CompletionTokens || got.TokensUsed != tc.want.TokensUsed {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
		switch {
		case (got.CostUSD == nil) != (tc.want.CostUSD == nil):
			t.Errorf("%s: cost reported = %v, want %v", name, got.CostUSD != nil, tc.want.CostUSD != nil)
		case got.CostUSD != nil && *got.CostUSD != *tc.want.CostUSD:
			t.Errorf("%s: cost = %v, want %v", name, *got.CostUSD, *tc.want.CostUSD)
		}
	}
}

func usageOf(b Backend, modelRef string) types.UsageCounts {
	return b.(UsageReporter).UsageSnapshot()[modelRef]
}

func TestTallyAddsUpConcurrentCallsPerModel(t *testing.T) {
	// "priced" reports a cost, "local" reports tokens only, "bare" reports nothing.
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Model string }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		switch req.Model {
		case "priced":
			w.Write([]byte(`{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":100,"completion_tokens":7,"total_tokens":107,"cost":0.25}}`))
		case "local":
			w.Write([]byte(`{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":11,"completion_tokens":3,"total_tokens":14}}`))
		default:
			w.Write([]byte(`{"choices":[{"message":{"content":"x"}}]}`))
		}
	})

	const perModel = 40
	var wg sync.WaitGroup
	for _, model := range []string{"test/priced", "test/local", "test/bare"} {
		for range perModel {
			wg.Go(func() {
				if _, err := b.Generate(context.Background(), model, nil); err != nil {
					t.Error(err)
				}
			})
		}
	}
	wg.Wait()

	for model, want := range map[string]types.UsageCounts{
		"test/priced": {Calls: perModel, PromptTokens: 100 * perModel, CompletionTokens: 7 * perModel, CostUSD: 0.25 * perModel},
		"test/local":  {Calls: perModel, PromptTokens: 11 * perModel, CompletionTokens: 3 * perModel, CallsWithoutCost: perModel},
		"test/bare":   {Calls: perModel, CallsWithoutCost: perModel, CallsWithoutUsage: perModel},
	} {
		if got := usageOf(b, model); got != want {
			t.Errorf("%s: tally = %+v, want %+v", model, got, want)
		}
	}
	if n := len(b.(UsageReporter).UsageSnapshot()); n != 3 {
		t.Errorf("snapshot has %d models, want 3", n)
	}
}

func TestTallyCountsARetriedCallOnceAndAFailedCallNotAtAll(t *testing.T) {
	const body = `{"choices":[{"message":{"content":"x"}}],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11,"cost":0.5}}`
	var calls atomic.Int32
	b := newTestBackend(t, "k", func(w http.ResponseWriter, r *http.Request) {
		// The first call succeeds on its third attempt; every later one fails.
		if calls.Add(1) == 3 {
			w.Write([]byte(body))
			return
		}
		// A body a careless client would tally from a failed attempt.
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(body))
	})

	if _, err := generate(b); err != nil {
		t.Fatal(err)
	}
	want := types.UsageCounts{Calls: 1, PromptTokens: 9, CompletionTokens: 2, CostUSD: 0.5}
	if got := usageOf(b, "test/model"); got != want {
		t.Errorf("after a call that succeeded on attempt 3: tally = %+v, want %+v", got, want)
	}

	if _, err := generate(b); err == nil {
		t.Fatal("Generate succeeded against a server that now always fails")
	}
	if calls.Load() != 3+maxAttempts {
		t.Fatalf("server saw %d requests, want %d", calls.Load(), 3+maxAttempts)
	}
	if got := usageOf(b, "test/model"); got != want {
		t.Errorf("after a call that failed every attempt: tally = %+v, want it unchanged at %+v", got, want)
	}
}

func TestMeterUsageReportsOnlyWhatHappenedSinceItStarted(t *testing.T) {
	var tally Tally
	add := func(model string, prompt int, cost *float64) {
		tally.Add(&types.BackendResponse{Model: model, UsageReported: true, PromptTokens: prompt, CompletionTokens: 1, CostUSD: cost})
	}
	half := 0.5
	add("b/judge", 1000, &half)
	add("z/idle", 1000, &half)

	stop := MeterUsage(tallyBackend{&tally})
	add("b/judge", 20, &half)
	add("b/judge", 30, nil)
	add("a/target", 5, &half)
	got := stop()

	want := &types.Usage{
		Models: []types.ModelUsage{
			{Model: "a/target", UsageCounts: types.UsageCounts{Calls: 1, PromptTokens: 5, CompletionTokens: 1, CostUSD: 0.5}},
			{Model: "b/judge", UsageCounts: types.UsageCounts{Calls: 2, PromptTokens: 50, CompletionTokens: 2, CostUSD: 0.5, CallsWithoutCost: 1}},
		},
		Total: types.UsageCounts{Calls: 3, PromptTokens: 55, CompletionTokens: 3, CostUSD: 1, CallsWithoutCost: 1},
	}
	if len(got.Models) != len(want.Models) {
		t.Fatalf("models = %+v, want %+v (sorted, without the model that was not called)", got.Models, want.Models)
	}
	for i := range want.Models {
		if got.Models[i] != want.Models[i] {
			t.Errorf("Models[%d] = %+v, want %+v", i, got.Models[i], want.Models[i])
		}
	}
	if got.Total != want.Total {
		t.Errorf("Total = %+v, want %+v", got.Total, want.Total)
	}
	if got.Total.CostComplete() {
		t.Error("CostComplete is true although one call reported no cost")
	}
}

// tallyBackend is a Backend whose usage comes from a Tally filled by the test.
type tallyBackend struct{ *Tally }

func (tallyBackend) Generate(context.Context, string, []types.Message, ...Option) (*types.BackendResponse, error) {
	return nil, nil
}
