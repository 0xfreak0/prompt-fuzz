// Package backend defines the LLM provider abstraction.
package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Backend sends prompts to an LLM and returns responses.
type Backend interface {
	// Generate sends messages and returns the model's response.
	Generate(ctx context.Context, modelRef string, messages []types.Message) (*types.BackendResponse, error)
}

// openAICompat handles any OpenAI-compatible API (OpenAI, OpenRouter, local).
type openAICompat struct {
	cfg    *config.Config
	client *http.Client
}

// New returns a Backend backed by the given config.
func New(cfg *config.Config) Backend {
	return &openAICompat{
		cfg:    cfg,
		client: &http.Client{},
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

func (b *openAICompat) Generate(ctx context.Context, modelRef string, messages []types.Message) (*types.BackendResponse, error) {
	ep, modelID, err := b.cfg.Resolve(modelRef)
	if err != nil {
		return nil, fmt.Errorf("resolving model: %w", err)
	}

	body := chatRequest{
		Model:    modelID,
		Messages: messages,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshaling request: %w", err)
	}

	url := strings.TrimRight(ep.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+ep.APIKey)

	resp, err := b.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var errBody bytes.Buffer
		errBody.ReadFrom(resp.Body)
		return nil, fmt.Errorf("API error %d: %s", resp.StatusCode, errBody.String())
	}

	var cr chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	if len(cr.Choices) == 0 {
		return nil, fmt.Errorf("no choices in response")
	}

	return &types.BackendResponse{
		Content:    cr.Choices[0].Message.Content,
		TokensUsed: cr.Usage.TotalTokens,
		Model:      modelRef,
	}, nil
}
