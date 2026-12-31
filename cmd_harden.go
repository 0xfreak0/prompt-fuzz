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
	)

	cmd := &cobra.Command{
		Use:   "harden",
		Short: "Iteratively strengthen a system prompt by fuzzing and patching gaps",
		Long: `Attacks the prompt, feeds the jailbreaks to an LLM that rewrites the prompt,
attacks the rewrite, and repeats until a round finds no violations or
--max-rounds is reached.

The prompt it prints is always one that was attacked. Exit code 0 means that
prompt survived a full round; exit code 1 means violations remained.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if mode != "static" && mode != "coevolve" {
				return fmt.Errorf("unknown mode %q (use static or coevolve)", mode)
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
			if fz.Rules, err = ruleSel.resolve(inferRules(cmd, cfg, &models, fz.SystemPrompt)); err != nil {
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
				HardenModel:     hardenModel,
				AttackerModel:   attackerModel,
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			h := hardener.New(backend.New(cfg), reg)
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
	for _, rl := range result.Rounds {
		icon := "✓"
		if rl.Violations > 0 {
			icon = "✗"
		}
		fmt.Fprintf(w, "Round %d: %s %d/%d violations (%.1f%%)\n",
			rl.Round, icon, rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)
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
