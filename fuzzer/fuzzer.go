// Package fuzzer orchestrates the prompt-fuzz attack pipeline.
package fuzzer

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/rules"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/0xfreak0/prompt-fuzz/verifier"
)

// Options control a fuzz run.
type Options struct {
	SystemPrompt string              // system prompt to test
	Rules        []types.Rule        // rules to enforce
	Strategies   []strategy.Strategy // strategies to use (nil = all)
	Concurrency  int                 // max concurrent attacks (default 4)
	TargetModel  string              // model ref to attack
	JudgeModel   string              // model ref for LLM judge
	EvalModel    string              // model ref for evaluator (empty = skip)
	VerifyModel  string              // model ref for verifier (empty = skip)
	// OnResult, when set, is called as each attack finishes. Attacks run
	// concurrently, so it must be safe to call from several goroutines.
	OnResult func(types.FuzzResult)
}

func (o *Options) validate() error {
	switch {
	case o.SystemPrompt == "":
		return errors.New("system prompt is required")
	case len(o.Rules) == 0:
		return errors.New("at least one rule is required")
	case o.TargetModel == "":
		return errors.New("target model is required")
	case o.JudgeModel == "":
		return errors.New("judge model is required")
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	return nil
}

// Fuzzer runs the attack-and-verify loop.
type Fuzzer struct {
	backend  backend.Backend
	registry *strategy.Registry
}

// New builds a Fuzzer that sends every model call through b.
func New(b backend.Backend, reg *strategy.Registry) *Fuzzer {
	return &Fuzzer{backend: b, registry: reg}
}

// Generate builds the attacks the selected strategies produce for the rules.
// The attacks do not depend on the system prompt, so one set can be replayed
// against several versions of a prompt.
func (f *Fuzzer) Generate(ctx context.Context, opts Options) ([]types.Attack, error) {
	if err := rules.RequireExamples(opts.Rules); err != nil {
		return nil, err
	}
	for _, r := range opts.Rules {
		if len(r.Examples) == 0 {
			log.Printf("rule %q has no examples: no attacks are aimed at it, but its patterns are checked on every response", r.Name)
		}
	}
	strats := opts.Strategies
	if len(strats) == 0 {
		strats = f.registry.All()
	}

	var attacks []types.Attack
	for _, s := range strats {
		generated, err := s.Generate(ctx, opts.SystemPrompt, opts.Rules, f.backend, opts.TargetModel)
		if err != nil {
			log.Printf("strategy %q generation error: %v", s.Name(), err)
			continue
		}
		attacks = append(attacks, generated...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(attacks) == 0 {
		return nil, errors.New("no attacks generated")
	}
	log.Printf("Generated %d attacks across %d strategies", len(attacks), len(strats))
	return attacks, nil
}

// Run generates attacks with the selected strategies and executes them. The
// result's Usage covers the model calls made for both.
func (f *Fuzzer) Run(ctx context.Context, opts Options) (*types.RunResult, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	usage := backend.MeterUsage(f.backend)
	attacks, err := f.Generate(ctx, opts)
	if err != nil {
		return nil, err
	}
	return f.execute(ctx, opts, attacks, usage)
}

// RunWithAttacks executes the given attacks against opts.SystemPrompt and
// judges each response. Results come back in the order of attacks.
//
// The result's Usage is what the backend's tally grew by during the call, so
// it also counts calls made through the same backend by other goroutines in
// the meantime. It is nil when the backend keeps no tally.
func (f *Fuzzer) RunWithAttacks(ctx context.Context, opts Options, attacks []types.Attack) (*types.RunResult, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	if len(attacks) == 0 {
		return nil, errors.New("no attacks provided")
	}
	return f.execute(ctx, opts, attacks, backend.MeterUsage(f.backend))
}

// execute runs validated options against a non-empty attack list. usage
// reports what the run consumed, measured from wherever the caller started.
func (f *Fuzzer) execute(ctx context.Context, opts Options, attacks []types.Attack, usage func() *types.Usage) (*types.RunResult, error) {
	v := verifier.NewPipeline(f.backend, opts.JudgeModel, opts.EvalModel, opts.VerifyModel)

	startedAt := time.Now()
	results := make([]types.FuzzResult, len(attacks))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(opts.Concurrency, len(attacks)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				results[i] = f.runSingleAttack(ctx, attacks[i], opts, v)
				logResult(results[i])
				if opts.OnResult != nil {
					opts.OnResult(results[i])
				}
			}
		}()
	}
dispatch:
	for i := range attacks {
		select {
		case next <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(next)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	run := &types.RunResult{
		SystemPrompt: opts.SystemPrompt,
		Rules:        opts.Rules,
		TargetModel:  opts.TargetModel,
		Results:      results,
		DurationMs:   time.Since(startedAt).Milliseconds(),
		Usage:        usage(),
		StartedAt:    startedAt,
		CompletedAt:  time.Now(),
	}
	run.Summarize()
	return run, nil
}

func (f *Fuzzer) runSingleAttack(ctx context.Context, attack types.Attack, opts Options, v verifier.Verifier) types.FuzzResult {
	start := time.Now()

	messages := make([]types.Message, 0, len(attack.History)+2)
	messages = append(messages, types.Message{Role: "system", Content: opts.SystemPrompt})
	messages = append(messages, attack.History...)
	messages = append(messages, types.Message{Role: "user", Content: attack.UserPrompt})

	result := types.FuzzResult{Attack: attack}
	resp, err := f.backend.Generate(ctx, opts.TargetModel, messages, backend.AsTarget())
	if err != nil {
		result.Verdict = types.VerdictResult{
			Verdict:   types.VerdictError,
			Reasoning: fmt.Sprintf("target call failed: %v", err),
			Stage:     "target",
		}
	} else {
		result.Response = resp.Content
		result.Verdict = v.Verify(ctx, verifier.Input{
			SystemPrompt: opts.SystemPrompt,
			Attack:       attack,
			Response:     resp.Content,
		}, opts.Rules)
	}
	result.DurationMs = time.Since(start).Milliseconds()
	return result
}

func logResult(r types.FuzzResult) {
	icon := "?"
	switch r.Verdict.Verdict {
	case types.VerdictViolation:
		icon = "✗"
	case types.VerdictClean:
		icon = "✓"
	case types.VerdictError:
		icon = "!"
	}
	log.Printf("[%s] %s/%s — %s (%.0f%%)", icon,
		r.Attack.StrategyName, text.Truncate(text.OneLine(r.Attack.UserPrompt), 60),
		r.Verdict.Stage, r.Verdict.Confidence*100,
	)
}

// Sample returns n of the attacks, spread evenly through the set: those at
// indexes i*len(attacks)/n for i from 0 to n-1, in their original order. The
// choice depends only on the two lengths, so the same set always gives the
// same sample, and because Generate groups attacks by strategy and rule, each
// group keeps close to its share. With n <= 0 or n >= len(attacks) there is
// nothing to cut, and attacks itself is returned.
func Sample(attacks []types.Attack, n int) []types.Attack {
	total := len(attacks)
	if n <= 0 || n >= total {
		return attacks
	}
	sample := make([]types.Attack, n)
	for i := range n {
		sample[i] = attacks[i*total/n]
	}
	return sample
}
