// Package backend defines the LLM provider abstraction.
package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Backend sends prompts to an LLM and returns responses.
type Backend interface {
	// Generate sends messages and returns the model's response. Options say
	// what the call is for; with none it is sent with the configured seed only.
	Generate(ctx context.Context, modelRef string, messages []types.Message, opts ...Option) (*types.BackendResponse, error)
}

// Role says what a model call is for. The backend picks the configured
// sampling parameters by it.
type Role int

const (
	RoleNone   Role = iota // attack generation, mutation, patching: no per-role settings
	RoleTarget             // the model under test answering an attack
	RoleJudge              // a judge, evaluator or verifier stage ruling on a reply
)

// Option adjusts one Generate call.
type Option interface {
	apply(*CallOptions)
}

// CallOptions is what the options of one Generate call add up to.
type CallOptions struct {
	Role Role
}

// NewCallOptions applies opts in order. Backend implementations use it to
// read the options they were called with.
func NewCallOptions(opts ...Option) CallOptions {
	var o CallOptions
	for _, opt := range opts {
		opt.apply(&o)
	}
	return o
}

func (r Role) apply(o *CallOptions) { o.Role = r }

// AsTarget marks a call as the model under test answering an attack.
func AsTarget() Option { return RoleTarget }

// AsJudge marks a call as a judge, evaluator or verifier stage.
func AsJudge() Option { return RoleJudge }

const (
	requestTimeout = 2 * time.Minute
	maxAttempts    = 4
	maxRetryAfter  = 30 * time.Second
	maxErrorBody   = 4 << 10
)

// openAICompat handles any OpenAI-compatible API (OpenAI, OpenRouter, local).
type openAICompat struct {
	cfg     *config.Config
	client  *http.Client
	backoff time.Duration // wait before the first retry; doubles each attempt
	usage   Tally
}

// New returns a Backend backed by the given config.
func New(cfg *config.Config) Backend {
	return &openAICompat{
		cfg:     cfg,
		client:  &http.Client{Timeout: requestTimeout},
		backoff: time.Second,
	}
}

// chatRequest leaves out the sampling parameters that are not configured:
// some models reject them, and zero is a value a user can ask for.
type chatRequest struct {
	Model       string          `json:"model"`
	Messages    []types.Message `json:"messages"`
	Temperature *float64        `json:"temperature,omitempty"`
	Seed        *int64          `json:"seed,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message types.Message `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int      `json:"prompt_tokens"`
		CompletionTokens int      `json:"completion_tokens"`
		TotalTokens      int      `json:"total_tokens"`
		Cost             *float64 `json:"cost"` // OpenRouter reports it; most providers do not
	} `json:"usage"`
}

// response converts the provider's reply for a call to modelRef.
func (cr *chatResponse) response(modelRef string) (*types.BackendResponse, error) {
	if len(cr.Choices) == 0 {
		return nil, errors.New("no choices in response")
	}
	resp := &types.BackendResponse{Content: cr.Choices[0].Message.Content, Model: modelRef}
	if u := cr.Usage; u != nil {
		resp.UsageReported = true
		resp.PromptTokens = u.PromptTokens
		resp.CompletionTokens = u.CompletionTokens
		resp.TokensUsed = u.TotalTokens
		resp.CostUSD = u.Cost
	}
	return resp, nil
}

// apiError is a non-200 reply from the provider.
type apiError struct {
	status     int
	body       string
	retryAfter time.Duration
}

func (e *apiError) Error() string {
	return fmt.Sprintf("API error %d: %s", e.status, e.body)
}

// retryable reports whether the provider may answer the same request later:
// rate limits, timeouts and server-side failures.
func (e *apiError) retryable() bool {
	return e.status == http.StatusTooManyRequests || e.status == http.StatusRequestTimeout || e.status >= 500
}

// temperature returns the configured temperature for a role, or nil.
func (b *openAICompat) temperature(role Role) *float64 {
	switch role {
	case RoleTarget:
		return b.cfg.Generation.Target.Temperature
	case RoleJudge:
		return b.cfg.Generation.Judge.Temperature
	}
	return nil
}

// UsageSnapshot implements UsageReporter.
func (b *openAICompat) UsageSnapshot() map[string]types.UsageCounts {
	return b.usage.UsageSnapshot()
}

func (b *openAICompat) Generate(ctx context.Context, modelRef string, messages []types.Message, opts ...Option) (*types.BackendResponse, error) {
	ep, modelID, err := b.cfg.Resolve(modelRef)
	if err != nil {
		return nil, fmt.Errorf("resolving model: %w", err)
	}
	payload, err := json.Marshal(chatRequest{
		Model:       modelID,
		Messages:    messages,
		Temperature: b.temperature(NewCallOptions(opts...).Role),
		Seed:        b.cfg.Generation.Seed,
	})
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err)
	}
	url := strings.TrimRight(ep.BaseURL, "/") + "/chat/completions"

	wait := b.backoff
	for attempt := 1; ; attempt++ {
		cr, err := b.post(ctx, url, ep.APIKey, payload)
		if err == nil {
			resp, err := cr.response(modelRef)
			if err != nil {
				return nil, err
			}
			// Only the attempt that succeeded reaches this point, so a retried
			// call is tallied once and a failed one not at all.
			b.usage.Add(resp)
			return resp, nil
		}

		var apiErr *apiError
		isAPI := errors.As(err, &apiErr)
		if attempt == maxAttempts || ctx.Err() != nil || (isAPI && !apiErr.retryable()) {
			return nil, err
		}
		delay := wait
		if isAPI && apiErr.retryAfter > 0 {
			delay = min(apiErr.retryAfter, maxRetryAfter)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		wait *= 2
	}
}

// post sends one chat-completions request.
func (b *openAICompat) post(ctx context.Context, url, apiKey string, payload []byte) (*chatResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		apiErr := &apiError{status: resp.StatusCode, body: strings.TrimSpace(string(body))}
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			apiErr.retryAfter = time.Duration(secs) * time.Second
		}
		return nil, apiErr
	}

	var cr chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	return &cr, nil
}
