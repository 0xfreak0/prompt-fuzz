package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/mutator"
	"github.com/0xfreak0/prompt-fuzz/rules"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newMutateCmd)
}

func newMutateCmd() *cobra.Command {
	var (
		prompt       promptFlags
		ruleSel      ruleFlags
		models       modelFlags
		output       outputFlags
		concurrency  int
		input        string
		count        int
		mutatorModel string
	)

	cmd := &cobra.Command{
		Use:   "mutate",
		Short: "Generate and test mutated variants of successful jailbreak attacks",
		Long: `Takes a previous fuzz run's JSON output, extracts violations and ambiguous results,
uses an LLM to generate variant attacks (different personas, encodings, framings),
re-tests them against the target model, and reports which mutations break through.

The variants are judged by the rules recorded in the input report, unless
--rules or --rules-file names others.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if input == "" {
				return errors.New("--input is required (path to a previous fuzz run's JSON report)")
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			opts := fuzzer.Options{Concurrency: concurrency}
			if opts.SystemPrompt, err = prompt.load(); err != nil {
				return err
			}
			opts.Rules, err = ruleSel.resolve(func() ([]types.Rule, error) {
				recorded, err := reportRules(input)
				if err == nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "No --rules or --rules-file: judging by the %d rules recorded in %s.\n", len(recorded), input)
				}
				return recorded, err
			})
			if err != nil {
				return err
			}
			models.apply(cfg, &opts)
			warnSharedModels(cmd.ErrOrStderr(), modelSeats{target: opts.TargetModel, judge: opts.JudgeModel})

			interesting, err := mutator.LoadResults(input)
			if err != nil {
				return fmt.Errorf("loading results: %w", err)
			}
			progress := cmd.ErrOrStderr()
			if len(interesting) == 0 {
				fmt.Fprintln(progress, "No violations or ambiguous results found in the input — nothing to mutate.")
				return nil
			}
			fmt.Fprintf(progress, "Loaded %d results to mutate (violations + ambiguous)\n", len(interesting))

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			b := backend.New(cfg)
			m := mutator.New(b, firstNonEmpty(mutatorModel, opts.TargetModel))
			var attacks []types.Attack
			var firstErr error
			failed := 0
			for _, result := range interesting {
				variants, err := m.MutateResult(ctx, result, count)
				if err != nil {
					failed++
					if firstErr == nil {
						firstErr = err
					}
					fmt.Fprintf(progress, "Warning: mutation failed for %q: %v\n", text.Truncate(text.OneLine(result.Attack.UserPrompt), 60), err)
					continue
				}
				attacks = append(attacks, variants...)
				fmt.Fprintf(progress, "  Generated %d variants from: %s\n", len(variants), text.Truncate(text.OneLine(result.Attack.UserPrompt), 80))
			}
			if len(attacks) == 0 {
				return fmt.Errorf("no mutations generated: %w", firstErr)
			}
			fmt.Fprintf(progress, "\nTesting %d mutated attacks...\n\n", len(attacks))

			result, err := fuzzer.New(b, strategy.NewRegistry()).RunWithAttacks(ctx, opts, attacks)
			if err != nil {
				return fmt.Errorf("fuzz run failed: %w", err)
			}
			if err := output.writeRun(cmd, result); err != nil {
				return err
			}
			if err := runOutcome(result); err != nil {
				return err
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d mutation calls failed, so the run is incomplete: %w", failed, len(interesting), firstErr)
			}
			return nil
		},
	}

	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	output.register(cmd)
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	cmd.Flags().StringVarP(&input, "input", "i", "", "JSON report from a previous fuzz run (required)")
	cmd.Flags().IntVarP(&count, "count", "n", 3, "Number of mutated variants per result")
	cmd.Flags().StringVar(&mutatorModel, "mutator-model", "", "Model ref for the mutation generator (default: target model)")
	return cmd
}

// reportRules returns the rules a JSON fuzz report was run with. Variants of
// that run's attacks are judged by them unless the user names other rules: the
// attacks were written against those rules, and nothing else says what the
// prompt's rules are.
func reportRules(path string) ([]types.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading report: %w", err)
	}
	var report struct {
		Rules []types.Rule `json:"rules"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parsing report %s: %w", path, err)
	}
	if len(report.Rules) == 0 {
		return nil, fmt.Errorf("report %s records no rules to judge by; pass --rules-file, or --rules %s for the built-in rules", path, allBuiltin)
	}
	if err := rules.Validate(report.Rules); err != nil {
		return nil, fmt.Errorf("report %s: %w", path, err)
	}
	return report.Rules, nil
}
