package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/mutator"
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
re-tests them against the target model, and reports which mutations break through.`,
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
			if opts.Rules, err = ruleSel.load(); err != nil {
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
			for _, result := range interesting {
				variants, err := m.MutateResult(ctx, result, count)
				if err != nil {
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
			return runOutcome(result)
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
