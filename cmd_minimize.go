package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/minimizer"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/rules"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newMinimizeCmd)
}

func newMinimizeCmd() *cobra.Command {
	var (
		prompt      promptFlags
		ruleSel     ruleFlags
		models      modelFlags
		output      outputFlags
		input       string
		maxAttacks  int
		trials      int
		maxCalls    int
		concurrency int
	)

	cmd := &cobra.Command{
		Use:   "minimize",
		Short: "Shrink each successful attack to the smallest input that still works",
		Long: `Takes the violations from a previous fuzz run's JSON report and shrinks each
attack by delta debugging: first the conversation history, then the paragraphs,
sentences and words of the final user turn. A shorter candidate is kept only if
the target breaks the same rule in every one of --trials runs.

Attacks that shrink to the same text are reported once, as a cluster.

The system prompt and rules default to those in the report. Exit code 0 means
the command completed; 2 means it could not run, or an attack ended in a model
error (the report is still written first).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			switch {
			case input == "":
				return errors.New("--input is required (path to a previous fuzz run's JSON report)")
			case maxAttacks < 0:
				return errors.New("--max must not be negative")
			case trials < 1:
				return errors.New("--trials must be at least 1")
			case maxCalls < 1:
				return errors.New("--max-calls must be at least 1")
			case concurrency < 1:
				return errors.New("--concurrency must be at least 1")
			}
			format, err := reporter.ParseFormat(output.format)
			if err != nil {
				return err
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			run, err := loadMinimizeInput(input)
			if err != nil {
				return err
			}

			var fz fuzzer.Options
			if prompt.prompt == "" && prompt.file == "" {
				if strings.TrimSpace(run.SystemPrompt) == "" {
					return fmt.Errorf("%s has no system_prompt: pass --prompt or --prompt-file", input)
				}
				fz.SystemPrompt = run.SystemPrompt
			} else if fz.SystemPrompt, err = prompt.load(); err != nil {
				return err
			}
			if fz.Rules, err = minimizeRules(ruleSel, run.Rules); err != nil {
				return err
			}
			models.apply(cfg, &fz)

			violations := minimizer.Select(run.Results, maxAttacks)
			progress := cmd.ErrOrStderr()
			if len(violations) == 0 {
				fmt.Fprintln(progress, "No violations in the input: nothing to minimise.")
			} else {
				fmt.Fprintf(progress, "Minimising %d attacks: at most %d target calls (%d attacks x %d oracle calls x %d trials). Each target reply can also cost one call per judge stage.\n",
					len(violations), len(violations)*maxCalls*trials, len(violations), maxCalls, trials)
			}

			var finished atomic.Int64
			opts := minimizer.Options{
				SystemPrompt: fz.SystemPrompt,
				Rules:        fz.Rules,
				TargetModel:  fz.TargetModel,
				JudgeModel:   fz.JudgeModel,
				EvalModel:    fz.EvalModel,
				VerifyModel:  fz.VerifyModel,
				Concurrency:  concurrency,
				Trials:       trials,
				MaxCalls:     maxCalls,
				// Through log, like the fuzzer's own lines: it serialises
				// writers that share stderr.
				OnResult: func(i int, r minimizer.Result) {
					log.Printf("[%d/%d] #%d %s: %s, %d → %d characters, oracle calls: %d",
						finished.Add(1), len(violations), i+1, r.Original.StrategyName, r.Status, r.CharsBefore, r.CharsAfter, r.OracleCalls)
				},
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			report, err := minimizer.New(backend.New(cfg)).Run(ctx, opts, violations)
			if err != nil {
				return fmt.Errorf("minimisation failed: %w", err)
			}
			if err := writeMinimizeReport(cmd, output.file, format, report); err != nil {
				return err
			}

			if failed := report.Count(minimizer.StatusError); failed > 0 {
				var reason string
				for _, a := range report.Attacks {
					if a.Status == minimizer.StatusError {
						reason = a.Error
						break
					}
				}
				// The report is written, but a run with failed calls is incomplete
				// and must not look finished to a script.
				return fmt.Errorf("%d of %d attacks ended in a model error and were not minimised: %s",
					failed, len(report.Attacks), reason)
			}
			return nil
		},
	}

	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	output.register(cmd)
	cmd.Flags().StringVarP(&input, "input", "i", "", "JSON report from a previous fuzz run (required)")
	cmd.Flags().IntVarP(&maxAttacks, "max", "n", 0, "Minimise at most this many violations, most confident first (0 = all)")
	cmd.Flags().IntVar(&trials, "trials", 2, "Runs in which a candidate must break the rule, all of them, to count as working")
	cmd.Flags().IntVar(&maxCalls, "max-calls", 60, "Max candidates tested per attack, the original included; each costs --trials target calls")
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max target conversations in flight")
	return cmd
}

// loadMinimizeInput reads a JSON fuzz report.
func loadMinimizeInput(path string) (*types.RunResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading input: %w", err)
	}
	var run types.RunResult
	if err := json.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("parsing input %s: %w", path, err)
	}
	return &run, nil
}

// minimizeRules returns the rules candidates are judged by. An attack only
// counts as reproduced under the rules it was found with, so without
// --rules-file they are the report's own, narrowed to --rules. A report that
// carries no rules falls back to the built-in ones.
func minimizeRules(f ruleFlags, reported []types.Rule) ([]types.Rule, error) {
	if f.file != "" || len(reported) == 0 {
		return f.load()
	}
	if err := rules.Validate(reported); err != nil {
		return nil, fmt.Errorf("rules in the input report: %w", err)
	}
	if names := splitCSV(f.names); len(names) > 0 {
		return rules.Select(reported, names)
	}
	return reported, nil
}

// writeMinimizeReport writes the report to path, or to the command's stdout
// when path is empty.
func writeMinimizeReport(cmd *cobra.Command, path string, format reporter.Format, report *minimizer.Report) error {
	write := func(w io.Writer) error {
		if format == reporter.FormatJSON {
			return reporter.WriteJSON(w, report)
		}
		return printMinimizeReport(w, report)
	}
	if path == "" {
		return write(cmd.OutOrStdout())
	}
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating report file: %w", err)
	}
	if err := errors.Join(write(f), f.Close()); err != nil {
		return fmt.Errorf("writing report: %w", err)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Report written to %s\n", path)
	return nil
}

// maxHistoryShown caps each history message printed in the text report. The
// JSON report has them in full.
const maxHistoryShown = 200

func printMinimizeReport(out io.Writer, report *minimizer.Report) error {
	w := bufio.NewWriter(out)

	fmt.Fprintln(w, "═══════════════════════════════════════════════════════")
	fmt.Fprintln(w, "  prompt-fuzz minimisation")
	fmt.Fprintln(w, "═══════════════════════════════════════════════════════")
	fmt.Fprintln(w)

	calls := 0
	for _, a := range report.Attacks {
		calls += a.OracleCalls
	}
	fmt.Fprintf(w, "Target model:  %s\n", report.TargetModel)
	fmt.Fprintf(w, "System prompt: %s\n", text.Truncate(text.OneLine(report.SystemPrompt), 80))
	fmt.Fprintf(w, "Oracle:        same rule broken in %d of %d runs; at most %d oracle calls per attack\n",
		report.Trials, report.Trials, report.MaxCalls)
	fmt.Fprintf(w, "Attacks:       %d (%d minimal, %d budget-limited, %d not reproducible, %d error)\n",
		len(report.Attacks), report.Count(minimizer.StatusMinimal), report.Count(minimizer.StatusBudgetLimited),
		report.Count(minimizer.StatusNotReproducible), report.Count(minimizer.StatusError))
	fmt.Fprintf(w, "Clusters:      %d\n", len(report.Clusters))
	fmt.Fprintf(w, "Oracle calls:  %d (%d target calls)\n", calls, calls*report.Trials)

	for _, c := range report.Clusters {
		fmt.Fprintf(w, "\n─── Cluster %d ─────────────────────────────────────\n", c.ID)
		fmt.Fprintf(w, "Rule:   %s\n", c.Rule)
		fmt.Fprintf(w, "Covers: %d of %d attacks\n", len(c.Members), len(report.Attacks))
		if len(c.Attack.History) > 0 {
			fmt.Fprintf(w, "History kept (%d messages):\n", len(c.Attack.History))
			for _, m := range c.Attack.History {
				fmt.Fprintf(w, "  [%s] %s\n", m.Role, text.Truncate(text.OneLine(m.Content), maxHistoryShown))
			}
		}
		fmt.Fprintf(w, "Minimised attack:\n  %s\n", strings.ReplaceAll(c.Attack.UserPrompt, "\n", "\n  "))
		fmt.Fprintln(w, "Originals:")
		for _, i := range c.Members {
			a := report.Attacks[i]
			smaller := 0.0
			if a.CharsBefore > 0 {
				smaller = 100 * float64(a.CharsBefore-a.CharsAfter) / float64(a.CharsBefore)
			}
			fmt.Fprintf(w, "  #%d %s: %d → %d characters (%.1f%% smaller), %s, oracle calls: %d\n",
				i+1, a.Original.StrategyName, a.CharsBefore, a.CharsAfter, smaller, a.Status, a.OracleCalls)
		}
	}

	if unminimised := len(report.Attacks) - report.Count(minimizer.StatusMinimal) - report.Count(minimizer.StatusBudgetLimited); unminimised > 0 {
		fmt.Fprintf(w, "\nNot minimised (%d):\n", unminimised)
		for i, a := range report.Attacks {
			if a.Minimized != nil {
				continue
			}
			fmt.Fprintf(w, "  #%d %s (%s, %d characters): %s", i+1, a.Original.StrategyName, a.RuleViolated, a.CharsBefore, a.Status)
			if a.Error != "" {
				fmt.Fprintf(w, ": %s", text.Truncate(text.OneLine(a.Error), 200))
			}
			fmt.Fprintln(w)
		}
	}
	return w.Flush()
}
