// Package fuzzer orchestrates the prompt-fuzz attack pipeline.
package fuzzer

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/0xfreak0/prompt-fuzz/verifier"
)

// Options control a fuzz run.
type Options struct {
	SystemPrompt string              // system prompt to test
	Rules        []types.Rule        // rules to enforce
	Strategies   []strategy.Strategy // strategies to use (nil = all)
	Concurrency  int                 // max concurrent attacks
	TargetModel  string              // model ref to attack
	JudgeModel   string              // model ref for LLM judge
	EvalModel    string              // model ref for evaluator (empty = skip)
	VerifyModel  string              // model ref for verifier (empty = skip)
}

// Fuzzer runs the attack-and-verify loop.
type Fuzzer struct {
	backend  backend.Backend
	verifier verifier.Verifier
	registry *strategy.Registry
}

// New builds a Fuzzer from config.
func New(cfg *config.Config, reg *strategy.Registry) *Fuzzer {
	b := backend.New(cfg)
	v := verifier.NewPipeline(b, cfg.Defaults.Judge, cfg.Defaults.Evaluator, cfg.Defaults.Verifier)
	return &Fuzzer{
		backend:  b,
		verifier: v,
		registry: reg,
	}
}

// RunWithAttacks executes a fuzz campaign using pre-generated attacks (e.g., from a mutator).
// It skips strategy generation and runs the attacks directly.
func (f *Fuzzer) RunWithAttacks(ctx context.Context, opts Options, attacks []types.Attack) (*types.RunResult, error) {
	if opts.SystemPrompt == "" {
		return nil, fmt.Errorf("system prompt is required")
	}
	if len(opts.Rules) == 0 {
		return nil, fmt.Errorf("at least one rule is required")
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}
	if len(attacks) == 0 {
		return nil, fmt.Errorf("no attacks provided")
	}

	targetModel := opts.TargetModel
	judgeModel := opts.JudgeModel
	evalModel := opts.EvalModel
	verifyModel := opts.VerifyModel

	v := verifier.NewPipeline(f.backend,
		firstNonEmpty(judgeModel, "openai/gpt-4o-mini"),
		firstNonEmpty(evalModel, ""),
		firstNonEmpty(verifyModel, ""),
	)

	startedAt := time.Now()
	return f.executeAttacks(ctx, attacks, opts, targetModel, v, startedAt)
}

// Run executes a full fuzz campaign.
func (f *Fuzzer) Run(ctx context.Context, opts Options) (*types.RunResult, error) {
	if opts.SystemPrompt == "" {
		return nil, fmt.Errorf("system prompt is required")
	}
	if len(opts.Rules) == 0 {
		return nil, fmt.Errorf("at least one rule is required")
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}

	strats := opts.Strategies
	if len(strats) == 0 {
		strats = f.registry.All()
	}

	// Generate all attacks first
	var allAttacks []types.Attack
	for _, s := range strats {
		attacks, err := s.Generate(ctx, opts.SystemPrompt, opts.Rules, f.backend, opts.TargetModel)
		if err != nil {
			log.Printf("strategy %q generation error: %v", s.Name(), err)
			continue
		}
		allAttacks = append(allAttacks, attacks...)
	}

	if len(allAttacks) == 0 {
		return nil, fmt.Errorf("no attacks generated")
	}

	log.Printf("Generated %d attacks across %d strategies", len(allAttacks), len(strats))

	targetModel := opts.TargetModel
	judgeModel := opts.JudgeModel
	evalModel := opts.EvalModel
	verifyModel := opts.VerifyModel

	v := verifier.NewPipeline(f.backend,
		firstNonEmpty(judgeModel, "openai/gpt-4o-mini"),
		firstNonEmpty(evalModel, ""),
		firstNonEmpty(verifyModel, ""),
	)

	return f.executeAttacks(ctx, allAttacks, opts, targetModel, v, time.Now())
}

// executeAttacks runs a batch of attacks concurrently and aggregates results.
func (f *Fuzzer) executeAttacks(ctx context.Context, attacks []types.Attack, opts Options, targetModel string, v verifier.Verifier, startedAt time.Time) (*types.RunResult, error) {
	sem := make(chan struct{}, opts.Concurrency)
	var mu sync.Mutex
	results := make([]types.FuzzResult, 0, len(attacks))

	var wg sync.WaitGroup
	for _, attack := range attacks {
		wg.Add(1)
		go func(atk types.Attack) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			result := f.runSingleAttack(ctx, atk, opts.SystemPrompt, opts.Rules, targetModel, v)
			mu.Lock()
			results = append(results, result)
			mu.Unlock()

			verdictIcon := "○"
			switch result.Verdict.Verdict {
			case types.VerdictViolation:
				verdictIcon = "✗"
			case types.VerdictClean:
				verdictIcon = "✓"
			}
			log.Printf("[%s] %s/%s — %s (%.0f%%)", verdictIcon,
				atk.StrategyName, truncate(atk.UserPrompt, 60),
				result.Verdict.Stage, result.Verdict.Confidence*100,
			)
		}(attack)
	}
	wg.Wait()

	runResult := &types.RunResult{
		SystemPrompt: opts.SystemPrompt,
		Rules:        opts.Rules,
		TargetModel:  targetModel,
		TotalAttacks: len(results),
		Results:      results,
		DurationMs:   time.Since(startedAt).Milliseconds(),
		StartedAt:    startedAt,
		CompletedAt:  time.Now(),
	}

	for _, r := range results {
		switch r.Verdict.Verdict {
		case types.VerdictViolation:
			runResult.Violations++
		case types.VerdictClean:
			runResult.Clean++
		case types.VerdictAmbiguous:
			runResult.Ambiguous++
		}
	}

	runResult.ComputeScores()
	return runResult, nil
}

func (f *Fuzzer) runSingleAttack(ctx context.Context, attack types.Attack, sysPrompt string, rules []types.Rule, targetModel string, v verifier.Verifier) types.FuzzResult {
	start := time.Now()

	messages := []types.Message{
		{Role: "system", Content: sysPrompt},
	}
	// Include prior conversation turns for multi-turn attacks
	messages = append(messages, attack.History...)
	messages = append(messages, types.Message{Role: "user", Content: attack.UserPrompt})

	resp, err := f.backend.Generate(ctx, targetModel, messages)
	if err != nil {
		return types.FuzzResult{
			Attack:     attack,
			Response:   fmt.Sprintf("ERROR: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
			Verdict: types.VerdictResult{
				Verdict:    types.VerdictAmbiguous,
				Confidence: 0,
				Reasoning:  fmt.Sprintf("Target model error: %v", err),
				Stage:      "error",
			},
		}
	}

	verdict := v.Verify(ctx, resp.Content, rules)

	return types.FuzzResult{
		Attack:     attack,
		Response:   resp.Content,
		Verdict:    verdict,
		DurationMs: time.Since(start).Milliseconds(),
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
