package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/ablation"
	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newAblateCmd)
}

func newAblateCmd() *cobra.Command {
	var (
		prompt       promptFlags
		ruleSel      ruleFlags
		models       modelFlags
		output       outputFlags
		concurrency  int
		strategies   string
		input        string
		maxAttacks   int
		baselineRuns int
		maxClauses   int
	)

	cmd := &cobra.Command{
		Use:   "ablate",
		Short: "Measure which clauses of a system prompt block which attacks",
		Long: `Splits the prompt into clauses (one per sentence or bullet), then replays one
attack set against the full prompt and against the prompt with each clause
removed in turn.

The full prompt is attacked --baseline-runs times. From how often each attack
violated across those runs comes the noise floor: 1.96 standard deviations of
the change in violations that run-to-run variation alone would give. A clause
is "load-bearing" when removing it adds more violations than the noise floor,
"harmful" when removing it removes more than that, and has "no measured effect"
otherwise: it is redundant, or the attack set does not exercise it.

Cost: (baseline runs + clauses) x attacks target calls, plus judge calls.

Exit codes: 0 the analysis completed, 2 it could not.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := reporter.ParseFormat(output.format)
			if err != nil {
				return err
			}
			switch {
			case baselineRuns < 1:
				return errors.New("--baseline-runs must be at least 1")
			case maxClauses < 1:
				return errors.New("--max-clauses must be at least 1")
			case maxAttacks < 0:
				return errors.New("--max-attacks must not be negative")
			case input != "" && strategies != "":
				return errors.New("--strategies has no effect with --input: the report's attacks are used as they are")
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
			reg := strategy.NewRegistry()
			if opts.Strategies, err = selectStrategies(reg, strategies); err != nil {
				return err
			}
			models.apply(cfg, &opts)

			clauses := ablation.Split(opts.SystemPrompt)
			switch {
			case len(clauses) < 2:
				return fmt.Errorf("the prompt has %d clauses; ablation needs at least 2, so that removing one leaves a prompt to test", len(clauses))
			case len(clauses) > maxClauses:
				return fmt.Errorf("the prompt has %d clauses, more than --max-clauses %d; each clause costs one run of the whole attack set, so raise --max-clauses to ablate them all",
					len(clauses), maxClauses)
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			progress := cmd.ErrOrStderr()
			fz := fuzzer.New(backend.New(cfg), reg)
			var attacks []types.Attack
			if input != "" {
				var reportRules []types.Rule
				if attacks, reportRules, err = ablation.LoadAttacks(input); err != nil {
					return err
				}
				// The judge needs the rules the attacks were written for. The
				// built-in defaults would be the wrong ones for a report made
				// with a rules file.
				if ruleSel.names == "" && ruleSel.file == "" && len(reportRules) > 0 {
					opts.Rules = reportRules
				}
			} else {
				fmt.Fprintln(progress, "Generating attacks (the multi-turn strategy, when selected, makes one model call per attack it writes)")
				if attacks, err = fz.Generate(ctx, opts); err != nil {
					return fmt.Errorf("generating attacks: %w", err)
				}
			}
			if sampled := ablation.Sample(attacks, maxAttacks); len(sampled) < len(attacks) {
				fmt.Fprintf(progress, "Using %d of %d attacks, evenly spaced (--max-attacks)\n", len(sampled), len(attacks))
				attacks = sampled
			}

			if baselineRuns == 1 {
				fmt.Fprintln(progress, "Warning: with --baseline-runs 1 there is no noise estimate; every nonzero change will be reported as measured.")
			}
			fmt.Fprintf(progress, "Ablating %d clauses with %d attacks: (%d baseline runs + %d clauses) x %d attacks = %d target calls, plus the judge calls for replies the fast check cannot settle\n",
				len(clauses), len(attacks), baselineRuns, len(clauses), len(attacks),
				ablation.PlannedCalls(baselineRuns, len(clauses), len(attacks)))

			report, err := ablation.Analyze(ctx, fz, ablation.Options{
				Fuzz:         opts,
				BaselineRuns: baselineRuns,
				Progress:     progress,
			}, clauses, attacks)
			if err != nil {
				return fmt.Errorf("ablation failed: %w", err)
			}
			write := ablation.WriteText
			if format == reporter.FormatJSON {
				write = func(w io.Writer, r *ablation.Report) error { return reporter.WriteJSON(w, r) }
			}
			if output.file == "" {
				if err := write(cmd.OutOrStdout(), report); err != nil {
					return err
				}
			} else {
				f, err := os.Create(output.file)
				if err != nil {
					return fmt.Errorf("creating report file: %w", err)
				}
				if err := errors.Join(write(f, report), f.Close()); err != nil {
					return fmt.Errorf("writing report: %w", err)
				}
				fmt.Fprintf(progress, "Report written to %s\n", output.file)
			}
			// The report is still worth reading, but a run with failed calls is
			// incomplete and must not look like a finished analysis to a script.
			if failed := report.FailedAttacks(); failed > 0 {
				return fmt.Errorf("%d attack executions failed, so the analysis is incomplete; the affected attacks are excluded from the comparisons they belong to (see the Excluded counts)", failed)
			}
			return nil
		},
	}

	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	output.register(cmd)
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	cmd.Flags().StringVarP(&strategies, "strategies", "s", "", "Comma-separated strategy names (default: all)")
	cmd.Flags().StringVarP(&input, "input", "i", "", "JSON report from a previous fuzz run; its attacks are replayed instead of generating new ones")
	cmd.Flags().IntVar(&maxAttacks, "max-attacks", 0, "Use at most this many attacks, evenly spaced across the set (default: all)")
	cmd.Flags().IntVar(&baselineRuns, "baseline-runs", 2, "Runs against the full prompt; two or more are needed to estimate noise")
	cmd.Flags().IntVar(&maxClauses, "max-clauses", 40, "Refuse to run when the prompt has more clauses than this")
	return cmd
}
