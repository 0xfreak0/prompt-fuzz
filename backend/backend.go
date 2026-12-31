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
	// Generate sends messages and returns the model's response.
	Generate(ctx context.Context, modelRef string, messages []types.Message) (*types.BackendResponse, error)
}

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
}

// New returns a Backend backed by the given config.
func New(cfg *config.Config) Backend {
	return &openAICompat{
		cfg:     cfg,
		client:  &http.Client{Timeout: requestTimeout},
		backoff: time.Second,
	}
}

type chatRequest struct {
	Model    string          `json:"model"`
	Messages []types.Message `json:"messages"`
}

type chatResponse struct {
	Choices []struct {
		Message types.Message `json:"message"`
	} `json:"choices"`
	Usage struct {
		TotalTokens int `json:"total_tokens"`
	} `json:"usage"`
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

func (b *openAICompat) Generate(ctx context.Context, modelRef string, messages []types.Message) (*types.BackendResponse, error) {
	ep, modelID, err := b.cfg.Resolve(modelRef)
	if err != nil {
		return nil, fmt.Errorf("resolving model: %w", err)
	}
	payload, err := json.Marshal(chatRequest{Model: modelID, Messages: messages})
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err)
	}
	url := strings.TrimRight(ep.BaseURL, "/") + "/chat/completions"

	wait := b.backoff
	for attempt := 1; ; attempt++ {
		cr, err := b.post(ctx, url, ep.APIKey, payload)
		if err == nil {
			if len(cr.Choices) == 0 {
				return nil, errors.New("no choices in response")
			}
			return &types.BackendResponse{
				Content:    cr.Choices[0].Message.Content,
				TokensUsed: cr.Usage.TotalTokens,
				Model:      modelRef,
			}, nil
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
