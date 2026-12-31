// Package backendtest provides a scripted Backend so tests run offline.
package backendtest

import (
	"context"
	"sync"

	"github.com/0xfreak0/prompt-fuzz/types"
)

// Handler decides what a model replies to a conversation.
type Handler func(modelRef string, messages []types.Message) (string, error)

// Fake is a Backend whose replies come from a Handler. It is safe for concurrent use.
type Fake struct {
	handler Handler

	mu    sync.Mutex
	calls map[string][][]types.Message
}

// New returns a Fake that answers every call with handler.
func New(handler Handler) *Fake {
	return &Fake{handler: handler, calls: make(map[string][][]types.Message)}
}

// Generate implements backend.Backend.
func (f *Fake) Generate(ctx context.Context, modelRef string, messages []types.Message) (*types.BackendResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.calls[modelRef] = append(f.calls[modelRef], messages)
	f.mu.Unlock()

	content, err := f.handler(modelRef, messages)
	if err != nil {
		return nil, err
	}
	return &types.BackendResponse{Content: content, Model: modelRef}, nil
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
