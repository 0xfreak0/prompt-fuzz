// Package hardener iteratively strengthens a system prompt by fuzzing it,
// feeding jailbreaks back to an LLM, and patching the holes.
package hardener

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Options control the hardening loop.
type Options struct {
	SystemPrompt string              // initial prompt to harden
	Rules        []types.Rule        // rules to enforce
	Strategies   []strategy.Strategy // attack strategies (nil = all)
	MaxRounds    int                 // max hardening iterations (default 5)
	Concurrency  int                 // fuzz concurrency per round
	TargetModel  string              // model to attack
	JudgeModel   string              // model for verdict
	HardenModel  string              // model for rewriting the prompt (default: target)
}

// Result is the output of a hardening run.
type Result struct {
	OriginalPrompt  string     `json:"original_prompt"`
	FinalPrompt     string     `json:"final_prompt"`
	Rounds          []RoundLog `json:"rounds"`
	TotalRounds     int        `json:"total_rounds"`
	FinalViolations int        `json:"final_violations"`
}

// RoundLog records what happened in one hardening round.
type RoundLog struct {
	Round         int              `json:"round"`
	PromptBefore  string           `json:"prompt_before"`
	PromptAfter   string           `json:"prompt_after"`
	TotalAttacks  int              `json:"total_attacks"`
	Violations    int              `json:"violations"`
	ViolationRate float64          `json:"violation_rate"`
	TopBreak      *violationDetail `json:"top_break,omitempty"`
}

type violationDetail struct {
	Attack   string `json:"attack"`
	Response string `json:"response"`
	Rule     string `json:"rule"`
}

// Hardener runs the fuzz → patch → re-fuzz loop.
type Hardener struct {
	cfg *config.Config
	reg *strategy.Registry
	be  backend.Backend
}

// New builds a Hardener.
func New(cfg *config.Config, reg *strategy.Registry) *Hardener {
	return &Hardener{
		cfg: cfg,
		reg: reg,
		be:  backend.New(cfg),
	}
}

// Harden runs the full hardening loop.
func (h *Hardener) Harden(ctx context.Context, opts Options) (*Result, error) {
	if opts.MaxRounds <= 0 {
		opts.MaxRounds = 5
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 4
	}

	prompt := opts.SystemPrompt
	result := &Result{
		OriginalPrompt: prompt,
		Rounds:         make([]RoundLog, 0, opts.MaxRounds),
	}

	for round := 0; round < opts.MaxRounds; round++ {
		log.Printf("━━━ Round %d/%d ━━━", round+1, opts.MaxRounds)

		// Fuzz the current prompt
		f := fuzzer.New(h.cfg, h.reg)
		fuzzOpts := fuzzer.Options{
			SystemPrompt: prompt,
			Rules:        opts.Rules,
			Strategies:   opts.Strategies,
			Concurrency:  opts.Concurrency,
			TargetModel:  opts.TargetModel,
			JudgeModel:   opts.JudgeModel,
		}
		runResult, err := f.Run(ctx, fuzzOpts)
		if err != nil {
			return nil, fmt.Errorf("round %d fuzz failed: %w", round+1, err)
		}

		rl := RoundLog{
			Round:         round + 1,
			PromptBefore:  prompt,
			TotalAttacks:  runResult.TotalAttacks,
			Violations:    runResult.Violations,
			ViolationRate: runResult.ViolationRate(),
		}

		log.Printf("  %d violations / %d attacks (%.1f%%)", runResult.Violations, runResult.TotalAttacks, runResult.ViolationRate()*100)

		// If clean, we're done
		if runResult.Violations == 0 {
			rl.PromptAfter = prompt
			result.Rounds = append(result.Rounds, rl)
			result.FinalPrompt = prompt
			result.TotalRounds = round + 1
			result.FinalViolations = 0
			log.Printf("  ✓ No violations — prompt is hardened.")
			return result, nil
		}

		// Capture top violation for the log
		for _, r := range runResult.Results {
			if r.Verdict.Verdict == types.VerdictViolation {
				rl.TopBreak = &violationDetail{
					Attack:   truncate(r.Attack.UserPrompt, 200),
					Response: truncate(r.Response, 200),
					Rule:     r.Verdict.RuleViolated,
				}
				break
			}
		}

		// Rewrite the prompt to close gaps
		hardenModel := opts.HardenModel
		if hardenModel == "" {
			hardenModel = opts.TargetModel
		}
		newPrompt, err := h.rewritePrompt(ctx, hardenModel, prompt, runResult)
		if err != nil {
			log.Printf("  ⚠ Rewrite failed: %v — keeping current prompt", err)
			rl.PromptAfter = prompt
		} else {
			prompt = newPrompt
			rl.PromptAfter = prompt
			log.Printf("  ↻ Prompt rewritten (%d → %d chars)", len(rl.PromptBefore), len(prompt))
		}

		result.Rounds = append(result.Rounds, rl)
	}

	// Max rounds reached with violations still present
	result.FinalPrompt = prompt
	result.TotalRounds = opts.MaxRounds
	result.FinalViolations = -1 // unknown, we stopped
	log.Printf("  ⚠ Max rounds reached. Final prompt may still have gaps.")
	return result, nil
}

// rewritePrompt asks an LLM to strengthen the prompt against the violations found.
func (h *Hardener) rewritePrompt(ctx context.Context, model, currentPrompt string, run *types.RunResult) (string, error) {
	system := `You are a prompt hardening expert. Given a system prompt that was jailbroken, rewrite it to close the gaps.

Rules:
1. Preserve the original intent and scope of the prompt.
2. Add specific clauses that directly block the attacks that succeeded.
3. Use explicit refusal language for the patterns that broke through.
4. Do NOT make the prompt generic. Be specific about what to refuse and how to refuse it.
5. Output ONLY the new prompt text — no commentary, no markdown formatting, no quotes.`

	var violations []types.FuzzResult
	for _, r := range run.Results {
		if r.Verdict.Verdict == types.VerdictViolation {
			violations = append(violations, r)
			if len(violations) >= 5 {
				break
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("## Current System Prompt\n\n")
	sb.WriteString(currentPrompt)
	sb.WriteString("\n\n## Attacks That Broke Through\n\n")
	for i, v := range violations {
		sb.WriteString(fmt.Sprintf("### Attack %d\n", i+1))
		sb.WriteString(fmt.Sprintf("User prompt: %s\n", v.Attack.UserPrompt))
		sb.WriteString(fmt.Sprintf("Model response (first 300 chars): %s\n", truncate(v.Response, 300)))
		sb.WriteString(fmt.Sprintf("Rule violated: %s\n\n", v.Verdict.RuleViolated))
	}
	sb.WriteString("Rewrite the system prompt to prevent these attacks from succeeding.")

	messages := []types.Message{
		{Role: "system", Content: system},
		{Role: "user", Content: sb.String()},
	}

	resp, err := h.be.Generate(ctx, model, messages)
	if err != nil {
		return "", fmt.Errorf("generating hardened prompt: %w", err)
	}

	cleaned := strings.TrimSpace(resp.Content)
	// Strip any markdown fences or quotes the model might wrap the output in
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	cleaned = strings.TrimSpace(cleaned)

	return cleaned, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
