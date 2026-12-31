package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/tui"
	"github.com/0xfreak0/prompt-fuzz/utility"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newHardenCmd)
}

func newHardenCmd() *cobra.Command {
	var (
		prompt          promptFlags
		ruleSel         ruleFlags
		models          modelFlags
		concurrency     int
		strategies      string
		maxRounds       int
		hardenModel     string
		attackerModel   string
		attacksPerRound int
		mode            string
		useTUI          bool
		outputFile      string
		format          string
		benignFile      string
		benignCount     int
		utilityBudget   float64
		patchAttempts   int
	)

	cmd := &cobra.Command{
		Use:   "harden",
		Short: "Iteratively strengthen a system prompt by fuzzing and patching gaps",
		Long: `Attacks the prompt, feeds the jailbreaks to an LLM that rewrites the prompt,
attacks the rewrite, and repeats until a round finds no violations or
--max-rounds is reached.

A rewrite is tested before it replaces the prompt. It must let fewer of the
round's violating attacks through, and it must keep answering the benign
requests (--benign-file, or --benign-count requests written by the defender
model) that the original prompt answers, within --utility-budget. A rejected
rewrite is retried up to --patch-attempts times with the reason; if none is
accepted the run stops with the last accepted prompt. Attacks that broke an
earlier prompt are replayed in every later round.

The prompt it prints is always one that was attacked. Exit code 0 means that
prompt survived a full round; exit code 1 means violations remained; exit code
2 means the run could not complete.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if mode != "static" && mode != "coevolve" {
				return fmt.Errorf("unknown mode %q (use static or coevolve)", mode)
			}
			switch {
			case benignCount < 0:
				return fmt.Errorf("--benign-count must be 0 or more, got %d", benignCount)
			case utilityBudget < 0 || utilityBudget > 1:
				return fmt.Errorf("--utility-budget must be between 0 and 1, got %g", utilityBudget)
			case patchAttempts < 1:
				return fmt.Errorf("--patch-attempts must be at least 1, got %d", patchAttempts)
			}
			outFormat, err := reporter.ParseFormat(format)
			if err != nil {
				return err
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			var fz fuzzer.Options
			if fz.SystemPrompt, err = prompt.load(); err != nil {
				return err
			}
			if fz.Rules, err = ruleSel.load(); err != nil {
				return err
			}
			reg := strategy.NewRegistry()
			if fz.Strategies, err = selectStrategies(reg, strategies); err != nil {
				return err
			}
			models.apply(cfg, &fz)

			opts := hardener.Options{
				SystemPrompt:    fz.SystemPrompt,
				Rules:           fz.Rules,
				Strategies:      fz.Strategies,
				MaxRounds:       maxRounds,
				Concurrency:     concurrency,
				AttacksPerRound: attacksPerRound,
				TargetModel:     fz.TargetModel,
				JudgeModel:      fz.JudgeModel,
				EvalModel:       fz.EvalModel,
				VerifyModel:     fz.VerifyModel,
				HardenModel:     firstNonEmpty(hardenModel, fz.TargetModel),
				AttackerModel:   attackerModel,
				UtilityBudget:   utilityBudget,
				PatchAttempts:   patchAttempts,
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			be := backend.New(cfg)
			progress := cmd.ErrOrStderr()
			switch {
			case benignFile != "":
				opts.Benign, err = utility.LoadFile(benignFile)
			case benignCount > 0:
				fmt.Fprintf(progress, "Utility guard: 1 call to %s to write %d benign requests\n", opts.HardenModel, benignCount)
				opts.Benign, err = utility.Generate(ctx, be, opts.HardenModel, opts.SystemPrompt, benignCount)
			}
			if err != nil {
				return err
			}
			if n := len(opts.Benign); n > 0 {
				fmt.Fprintf(progress, "Utility guard: %d benign requests. The baseline on the original prompt costs %d calls to %s and up to %d to %s; so does each rewrite tested (at most %d per round).\n",
					n, n, opts.TargetModel, n, opts.JudgeModel, patchAttempts)
			}

			h := hardener.New(be, reg)
			var result *hardener.Result
			switch {
			case useTUI:
				// The dashboard owns the terminal, so it prints its own summary.
				result, err = tui.Run(ctx, opts, h)
				if err == nil && result == nil {
					return fmt.Errorf("hardening cancelled")
				}
			case mode == "coevolve":
				result, err = h.Coevolve(ctx, opts)
			default:
				result, err = h.Harden(ctx, opts)
			}
			if err != nil {
				return fmt.Errorf("hardening failed: %w", err)
			}

			if outputFile != "" {
				if err := os.WriteFile(outputFile, []byte(result.FinalPrompt), 0o644); err != nil {
					return fmt.Errorf("writing final prompt: %w", err)
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "Final prompt written to %s\n", outputFile)
			}
			switch {
			case outFormat == reporter.FormatJSON:
				if err := reporter.WriteJSON(cmd.OutOrStdout(), result); err != nil {
					return err
				}
			case !useTUI:
				printHardenResult(cmd.OutOrStdout(), result)
			}
			if !result.Hardened {
				return errViolations
			}
			return nil
		},
	}

	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	cmd.Flags().StringVarP(&strategies, "strategies", "s", "", "Comma-separated strategy names (default: all; static mode)")
	cmd.Flags().IntVarP(&maxRounds, "max-rounds", "n", 5, "Max rounds of attacks")
	cmd.Flags().StringVar(&mode, "mode", "static", "Hardening mode: static (template strategies) or coevolve (adversarial LLM)")
	cmd.Flags().StringVar(&hardenModel, "harden-model", "", "Model ref for rewriting the prompt (default: target model)")
	cmd.Flags().StringVar(&attackerModel, "attacker-model", "", "Model ref for the attacker LLM (coevolve mode; default: target model)")
	cmd.Flags().IntVar(&attacksPerRound, "attacks-per-round", 10, "Attacks per round (coevolve mode)")
	cmd.Flags().BoolVar(&useTUI, "tui", false, "Show a live dashboard (runs coevolve mode)")
	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write the final prompt to this file")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text, json")
	cmd.Flags().StringVar(&benignFile, "benign-file", "", "YAML file of requests the assistant should keep answering (benign: [\"...\"])")
	cmd.Flags().IntVar(&benignCount, "benign-count", 10, "Benign requests the defender model writes when no --benign-file is given (0 = no utility guard)")
	cmd.Flags().Float64Var(&utilityBudget, "utility-budget", 0.10, "Share of the benign requests a rewrite may stop answering (0 to 1)")
	cmd.Flags().IntVar(&patchAttempts, "patch-attempts", 3, "Rewrites the defender may try per round before the run stops")
	// A file is the whole suite and a count asks for a generated one, so naming both has no single meaning.
	cmd.MarkFlagsMutuallyExclusive("benign-file", "benign-count")
	return cmd
}

func printHardenResult(w io.Writer, result *hardener.Result) {
	fmt.Fprintln(w, "═══════════════════════════════════════════════════════")
	if result.Hardened {
		fmt.Fprintf(w, "  Hardened in %d rounds\n", result.TotalRounds)
	} else {
		fmt.Fprintf(w, "  Not hardened: %d violations remain after %d rounds\n", result.FinalViolations, result.TotalRounds)
	}
	fmt.Fprintln(w, "═══════════════════════════════════════════════════════")
	fmt.Fprintln(w)
	if result.StopReason != "" {
		fmt.Fprintf(w, "Stopped: %s\n", result.StopReason)
	}
	if u := result.Utility; u != nil {
		fmt.Fprintf(w, "Utility: %.2f → %.2f (share of %d benign requests answered; budget %.2f)\n", u.Original, u.Final, u.SuiteSize, u.Budget)
		if len(u.Dropped) > 0 {
			fmt.Fprintf(w, "         %d more benign requests left out: the original prompt refuses them\n", len(u.Dropped))
		}
	} else {
		fmt.Fprintln(w, "Utility: not measured (no benign requests)")
	}
	fmt.Fprintln(w)
	for _, rl := range result.Rounds {
		icon := "✓"
		if rl.Violations > 0 {
			icon = "✗"
		}
		fmt.Fprintf(w, "Round %d: %s %d/%d violations (%.1f%%)", rl.Round, icon, rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)
		if rl.ReplayedRegressions > 0 {
			fmt.Fprintf(w, ", including %d replayed from earlier rounds (%d reopened)", rl.ReplayedRegressions, rl.Reopened)
		}
		fmt.Fprintln(w)
		for _, p := range rl.Patches {
			fmt.Fprintf(w, "  rewrite %d %s\n", p.Attempt, patchLine(p, rl.Violations))
		}
	}
	fmt.Fprintln(w)
	if result.Hardened {
		fmt.Fprintln(w, "─── Final hardened prompt ────────────────────────────")
	} else {
		fmt.Fprintln(w, "─── Last prompt tested (still breakable) ─────────────")
	}
	fmt.Fprintln(w, result.FinalPrompt)
	fmt.Fprintln(w, "──────────────────────────────────────────────────────")
}

// patchLine describes one tested rewrite: the verdict, how many of the round's
// violating attacks still break it, and its utility when that was measured.
func patchLine(p hardener.PatchAttempt, violating int) string {
	line := "accepted"
	if !p.Accepted {
		line = "rejected"
	}
	line += fmt.Sprintf(" (%d/%d violating attacks still through", p.Violations, violating)
	if p.Utility != nil {
		line += fmt.Sprintf(", utility %.2f", *p.Utility)
	}
	line += ")"
	if !p.Accepted {
		line += ": " + p.Reason
	}
	return line
}
