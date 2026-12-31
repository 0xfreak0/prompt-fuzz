package backend

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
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
		w.Write([]byte(`{"choices":[]}`))
	})
	if _, err := generate(b); err == nil {
		t.Error("Generate succeeded with no choices in the response")
	}
}
