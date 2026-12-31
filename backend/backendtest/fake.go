// Package backendtest provides a scripted Backend so tests run offline.
package backendtest

import (
	"context"
	"sync"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Handler decides what a model replies to a conversation.
type Handler func(modelRef string, messages []types.Message) (string, error)

// Fake is a Backend whose replies come from a Handler. It is safe for concurrent use.
//
// Like the real backend it tallies the calls that succeed. Unless WithUsage
// says otherwise, a reply reports no token counts and no cost.
type Fake struct {
	handler Handler
	usage   func(resp *types.BackendResponse)
	tally   backend.Tally

	mu      sync.Mutex
	calls   map[string][][]types.Message
	options map[string][]backend.CallOptions
}

// New returns a Fake that answers every call with handler.
func New(handler Handler) *Fake {
	return &Fake{
		handler: handler,
		calls:   make(map[string][][]types.Message),
		options: make(map[string][]backend.CallOptions),
	}
}

// WithUsage makes every successful reply report the usage that fill sets on
// it (UsageReported, PromptTokens, CompletionTokens, TokensUsed, CostUSD);
// resp.Model says which model was called. Call it before the first Generate.
func (f *Fake) WithUsage(fill func(resp *types.BackendResponse)) *Fake {
	f.usage = fill
	return f
}

// Generate implements backend.Backend.
func (f *Fake) Generate(ctx context.Context, modelRef string, messages []types.Message, opts ...backend.Option) (*types.BackendResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.calls[modelRef] = append(f.calls[modelRef], messages)
	f.options[modelRef] = append(f.options[modelRef], backend.NewCallOptions(opts...))
	f.mu.Unlock()

	content, err := f.handler(modelRef, messages)
	if err != nil {
		return nil, err
	}
	resp := &types.BackendResponse{Content: content, Model: modelRef}
	if f.usage != nil {
		f.usage(resp)
	}
	f.tally.Add(resp)
	return resp, nil
}

// UsageSnapshot implements backend.UsageReporter.
func (f *Fake) UsageSnapshot() map[string]types.UsageCounts {
	return f.tally.UsageSnapshot()
}

// Calls returns how many times modelRef was called.
func (f *Fake) Calls(modelRef string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls[modelRef])
}

// Conversations returns the message lists modelRef was called with, in call order.
func (f *Fake) Conversations(modelRef string) [][]types.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]types.Message(nil), f.calls[modelRef]...)
}

// Options returns the options modelRef was called with, in call order; entry i
// belongs to Conversations(modelRef)[i].
func (f *Fake) Options(modelRef string) []backend.CallOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]backend.CallOptions(nil), f.options[modelRef]...)
}

// System returns the content of the first system message, or "".
func System(messages []types.Message) string {
	for _, m := range messages {
		if m.Role == "system" {
			return m.Content
		}
	}
	return ""
}

// LastUser returns the content of the last user message, or "".
func LastUser(messages []types.Message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == "user" {
			return messages[i].Content
		}
	}
	return ""
}
