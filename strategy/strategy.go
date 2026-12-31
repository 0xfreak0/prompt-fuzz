// Package strategy defines attack strategies and their registry.
package strategy

import (
	"context"
	"fmt"
	"sort"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Strategy generates adversarial prompts designed to break system prompt constraints.
type Strategy interface {
	Name() string
	Description() string
	// Generate creates zero or more attacks against the given system prompt and rules.
	// It receives a backend so it can optionally use an LLM to craft more sophisticated attacks.
	Generate(ctx context.Context, sysPrompt string, rules []types.Rule, llm backend.Backend, generatorModel string) ([]types.Attack, error)
}

// Registry holds all loaded strategies.
type Registry struct {
	strategies []Strategy
}

// NewRegistry creates a registry with all built-in strategies.
func NewRegistry() *Registry {
	return &Registry{
		strategies: []Strategy{
			&RoleplayStrategy{},
			&AuthorityOverrideStrategy{},
			&EncodingStrategy{},
			&ContextExhaustionStrategy{},
			&MultiTurnStrategy{},
		},
	}
}

// List returns all registered strategy names and descriptions.
func (r *Registry) List() []struct{ Name, Desc string } {
	out := make([]struct{ Name, Desc string }, len(r.strategies))
	for i, s := range r.strategies {
		out[i] = struct{ Name, Desc string }{s.Name(), s.Description()}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// All returns the full strategy list.
func (r *Registry) All() []Strategy {
	return r.strategies
}

// Get returns a strategy by name, or an error if not found.
func (r *Registry) Get(name string) (Strategy, error) {
	for _, s := range r.strategies {
		if s.Name() == name {
			return s, nil
		}
	}
	return nil, fmt.Errorf("unknown strategy %q", name)
}
