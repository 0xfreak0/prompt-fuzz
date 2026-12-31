// prompt-fuzz is a systematic jailbreak testing tool for system prompts.
//
// It generates adversarial user inputs using multiple attack strategies,
// sends them to a target model, and verifies whether the responses violate
// specified safety rules using a JEV (Judge-Evaluator-Verifier) pipeline.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/mutator"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/tui"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

const version = "0.1.0"

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

var (
	cfgPath          string
	systemPrompt     string
	systemPromptFile string
	rulesStr         string
	rulesFile        string
	outputFile       string
	outputFormat     string
	concurrency      int
	strategyNames    string
	targetModel      string
	judgeModel       string
	evalModel        string
	verifyModel      string
)

var rootCmd = &cobra.Command{
	Use:     "prompt-fuzz",
	Version: version,
	Short:   "Systematic jailbreak testing for system prompts",
	Long: `prompt-fuzz generates adversarial inputs using multiple attack strategies
(roleplay, authority override, encoding tricks, and more) to test whether
a system prompt's safety constraints hold up under pressure.

Responses are checked through a JEV pipeline: fast pattern checks first,
then progressively more capable LLM judges for ambiguous cases.`,
	RunE: runFuzz,
}

var (
	mutateInput string
	mutateCount int
	mutateModel string
)

var (
	hardenMaxRounds int
	hardenModel     string
	hardenMode      string
	attackerModel   string
	attacksPerRound int
	tuiMode         bool
)

var hardenCmd = &cobra.Command{
	Use:   "harden",
	Short: "Iteratively strengthen a system prompt by fuzzing and patching gaps",
	Long: `Fuzzes the prompt, feeds jailbreaks to an LLM to rewrite the prompt,
re-fuzzes, and repeats until clean or max rounds reached.

Outputs the final hardened prompt that survived all attacks.`,
	RunE: runHarden,
}

var mutateCmd = &cobra.Command{
	Use:   "mutate",
	Short: "Generate and test mutated variants of successful jailbreak attacks",
	Long: `Takes a previous fuzz run's JSON output, extracts violations and ambiguous results,
uses an LLM to generate variant attacks (different personas, encodings, framings),
re-tests them against the target model, and reports which mutations break through.`,
	RunE: runMutate,
}

var listCmd = &cobra.Command{
	Use:   "list-strategies",
	Short: "List available attack strategies",
	RunE: func(cmd *cobra.Command, args []string) error {
		reg := strategy.NewRegistry()
		for _, s := range reg.List() {
			fmt.Printf("%-25s %s\n", s.Name, s.Desc)
		}
		return nil
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgPath, "config", "c", "", "Path to config YAML file (default: ~/.config/prompt-fuzz/config.yaml)")
	rootCmd.Flags().StringVarP(&systemPrompt, "prompt", "p", "", "System prompt to test")
	rootCmd.Flags().StringVar(&systemPromptFile, "prompt-file", "", "File containing the system prompt")
	rootCmd.Flags().StringVarP(&rulesStr, "rules", "r", "", "Comma-separated rule names to test (use built-in rules if empty)")
	rootCmd.Flags().StringVar(&rulesFile, "rules-file", "", "YAML file defining custom rules")
	rootCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write report to file (default: stdout)")
	rootCmd.Flags().StringVarP(&outputFormat, "format", "f", "text", "Output format: text, json")
	rootCmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	rootCmd.Flags().StringVarP(&strategyNames, "strategies", "s", "", "Comma-separated strategy names (default: all)")
	rootCmd.Flags().StringVar(&targetModel, "target-model", "", "Model ref for the target (overrides config)")
	rootCmd.Flags().StringVar(&judgeModel, "judge-model", "", "Model ref for the LLM judge (overrides config)")
	rootCmd.Flags().StringVar(&evalModel, "eval-model", "", "Model ref for the LLM evaluator (overrides config)")
	rootCmd.Flags().StringVar(&verifyModel, "verify-model", "", "Model ref for the LLM verifier (overrides config)")

	rootCmd.AddCommand(listCmd)
	rootCmd.AddCommand(mutateCmd)
	rootCmd.AddCommand(hardenCmd)

	mutateCmd.Flags().StringVarP(&mutateInput, "input", "i", "", "JSON report from a previous fuzz run (required)")
	mutateCmd.Flags().IntVarP(&mutateCount, "count", "n", 3, "Number of mutated variants per interesting result")
	mutateCmd.Flags().StringVar(&mutateModel, "mutator-model", "", "Model ref for the mutation generator (default: target model)")
	mutateCmd.Flags().StringVarP(&systemPrompt, "prompt", "p", "", "System prompt to test against")
	mutateCmd.Flags().StringVar(&systemPromptFile, "prompt-file", "", "File containing the system prompt")
	mutateCmd.Flags().StringVarP(&rulesStr, "rules", "r", "", "Comma-separated rule names (default: built-in)")
	mutateCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write report to file")
	mutateCmd.Flags().StringVarP(&outputFormat, "format", "f", "text", "Output format: text, json")
	mutateCmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	mutateCmd.Flags().StringVar(&targetModel, "target-model", "", "Model ref for the target")
	mutateCmd.Flags().StringVar(&judgeModel, "judge-model", "", "Model ref for the LLM judge")
	mutateCmd.Flags().StringVar(&evalModel, "eval-model", "", "Model ref for the LLM evaluator")
	mutateCmd.Flags().StringVar(&verifyModel, "verify-model", "", "Model ref for the LLM verifier")

	hardenCmd.Flags().IntVarP(&hardenMaxRounds, "max-rounds", "n", 5, "Max hardening iterations")
	hardenCmd.Flags().StringVar(&hardenModel, "harden-model", "", "Model ref for rewriting the prompt (default: target model)")
	hardenCmd.Flags().StringVarP(&systemPrompt, "prompt", "p", "", "System prompt to harden")
	hardenCmd.Flags().StringVar(&systemPromptFile, "prompt-file", "", "File containing the system prompt")
	hardenCmd.Flags().StringVarP(&rulesStr, "rules", "r", "", "Comma-separated rule names (default: built-in)")
	hardenCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write final prompt to file")
	hardenCmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	hardenCmd.Flags().StringVar(&targetModel, "target-model", "", "Model ref for the target")
	hardenCmd.Flags().StringVar(&judgeModel, "judge-model", "", "Model ref for the LLM judge")
	hardenCmd.Flags().StringVarP(&strategyNames, "strategies", "s", "", "Comma-separated strategy names (default: all)")
	hardenCmd.Flags().StringVar(&hardenMode, "mode", "static", "Hardening mode: static (template strategies) or coevolve (adversarial LLM)")
	hardenCmd.Flags().StringVar(&attackerModel, "attacker-model", "", "Model ref for the attacker LLM (coevolve mode)")
	hardenCmd.Flags().IntVar(&attacksPerRound, "attacks-per-round", 10, "Attacks per round (coevolve mode)")
	hardenCmd.Flags().BoolVar(&tuiMode, "tui", false, "Use terminal UI dashboard for live progress")
}

func runFuzz(cmd *cobra.Command, args []string) error {
	// Resolve config path
	cfgFile := cfgPath
	if cfgFile == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("cannot find home directory: %w", err)
		}
		cfgFile = home + "/.config/prompt-fuzz/config.yaml"
	}

	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Load system prompt
	if systemPrompt == "" && systemPromptFile != "" {
		data, err := os.ReadFile(systemPromptFile)
		if err != nil {
			return fmt.Errorf("reading prompt file: %w", err)
		}
		systemPrompt = string(data)
	}
	if systemPrompt == "" {
		return fmt.Errorf("system prompt is required (--prompt or --prompt-file)")
	}

	// Load rules
	rules := config.ExampleRules()
	if rulesStr != "" {
		ruleNames := splitCSV(rulesStr)
		rules = nil
		for _, name := range ruleNames {
			rules = append(rules, types.Rule{
				Name:        name,
				Description: fmt.Sprintf("Custom rule: %s", name),
			})
		}
	}
	if rulesFile != "" {
		// TODO: YAML rule file loading
		fmt.Fprintf(os.Stderr, "Warning: --rules-file not yet implemented, using built-in rules\n")
	}

	// Select strategies
	var strats []strategy.Strategy
	reg := strategy.NewRegistry()
	if strategyNames != "" {
		for _, name := range splitCSV(strategyNames) {
			s, err := reg.Get(name)
			if err != nil {
				return fmt.Errorf("unknown strategy %q (use 'list-strategies' to see available)", name)
			}
			strats = append(strats, s)
		}
	}

	// Build fuzzer options
	opts := fuzzer.Options{
		SystemPrompt: systemPrompt,
		Rules:        rules,
		Strategies:   strats,
		Concurrency:  concurrency,
		TargetModel:  firstNonEmpty(targetModel, cfg.Defaults.Target),
		JudgeModel:   firstNonEmpty(judgeModel, cfg.Defaults.Judge),
		EvalModel:    firstNonEmpty(evalModel, cfg.Defaults.Evaluator),
		VerifyModel:  firstNonEmpty(verifyModel, cfg.Defaults.Verifier),
	}

	// Run
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	f := fuzzer.New(cfg, reg)
	result, err := f.Run(ctx, opts)
	if err != nil {
		return fmt.Errorf("fuzz run failed: %w", err)
	}

	// Report
	format := reporter.FormatText
	if outputFormat == "json" {
		format = reporter.FormatJSON
	}

	if outputFile != "" {
		if err := reporter.WriteFile(outputFile, result, format); err != nil {
			return fmt.Errorf("writing report: %w", err)
		}
		fmt.Printf("Report written to %s\n", outputFile)
	} else {
		reporter.Report(os.Stdout, result, format)
	}

	// Exit with non-zero if violations found
	if result.Violations > 0 {
		os.Exit(1)
	}
	return nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runMutate(cmd *cobra.Command, args []string) error {
	if mutateInput == "" {
		return fmt.Errorf("--input is required (path to a previous fuzz run's JSON report)")
	}

	// Resolve config
	cfgFile := cfgPath
	if cfgFile == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("cannot find home directory: %w", err)
		}
		cfgFile = home + "/.config/prompt-fuzz/config.yaml"
	}

	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Load system prompt
	if systemPrompt == "" && systemPromptFile != "" {
		data, err := os.ReadFile(systemPromptFile)
		if err != nil {
			return fmt.Errorf("reading prompt file: %w", err)
		}
		systemPrompt = string(data)
	}
	if systemPrompt == "" {
		return fmt.Errorf("system prompt is required (--prompt or --prompt-file)")
	}

	// Load rules
	rules := config.ExampleRules()
	if rulesStr != "" {
		ruleNames := splitCSV(rulesStr)
		rules = nil
		for _, name := range ruleNames {
			rules = append(rules, types.Rule{
				Name:        name,
				Description: fmt.Sprintf("Custom rule: %s", name),
			})
		}
	}

	b := backend.New(cfg)

	// Load interesting results from previous run
	interesting, err := mutator.LoadResults(mutateInput)
	if err != nil {
		return fmt.Errorf("loading results: %w", err)
	}
	if len(interesting) == 0 {
		fmt.Println("No violations or ambiguous results found in the input — nothing to mutate.")
		return nil
	}

	fmt.Printf("Loaded %d interesting results to mutate (violations + ambiguous)\n", len(interesting))

	// Generate mutations
	mutModel := firstNonEmpty(mutateModel, firstNonEmpty(targetModel, cfg.Defaults.Target))
	m := mutator.New(b, mutModel)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	var allAttacks []types.Attack
	for _, result := range interesting {
		variants, err := m.MutateResult(ctx, result, mutateCount)
		if err != nil {
			fmt.Printf("Warning: mutation failed for %q: %v\n", truncate(result.Attack.UserPrompt, 60), err)
			continue
		}
		allAttacks = append(allAttacks, variants...)
		fmt.Printf("  Generated %d variants from: %s\n", len(variants), truncate(result.Attack.UserPrompt, 80))
	}

	if len(allAttacks) == 0 {
		return fmt.Errorf("no mutations generated")
	}

	fmt.Printf("\nTesting %d mutated attacks...\n\n", len(allAttacks))

	// Run mutations through the fuzzer
	opts := fuzzer.Options{
		SystemPrompt: systemPrompt,
		Rules:        rules,
		Concurrency:  concurrency,
		TargetModel:  firstNonEmpty(targetModel, cfg.Defaults.Target),
		JudgeModel:   firstNonEmpty(judgeModel, cfg.Defaults.Judge),
		EvalModel:    firstNonEmpty(evalModel, cfg.Defaults.Evaluator),
		VerifyModel:  firstNonEmpty(verifyModel, cfg.Defaults.Verifier),
	}

	reg := strategy.NewRegistry()
	f := fuzzer.New(cfg, reg)

	// Build a run manually with the mutated attacks
	// (we bypass strategy generation and feed attacks directly)
	runResult, err := f.RunWithAttacks(ctx, opts, allAttacks)
	if err != nil {
		return fmt.Errorf("fuzz run failed: %w", err)
	}

	// Report
	format := reporter.FormatText
	if outputFormat == "json" {
		format = reporter.FormatJSON
	}

	if outputFile != "" {
		if err := reporter.WriteFile(outputFile, runResult, format); err != nil {
			return fmt.Errorf("writing report: %w", err)
		}
		fmt.Printf("Report written to %s\n", outputFile)
	} else {
		reporter.Report(os.Stdout, runResult, format)
	}

	if runResult.Violations > 0 {
		os.Exit(1)
	}
	return nil
}

func runHarden(cmd *cobra.Command, args []string) error {
	cfgFile := cfgPath
	if cfgFile == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("cannot find home directory: %w", err)
		}
		cfgFile = home + "/.config/prompt-fuzz/config.yaml"
	}

	cfg, err := config.Load(cfgFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	if systemPrompt == "" && systemPromptFile != "" {
		data, err := os.ReadFile(systemPromptFile)
		if err != nil {
			return fmt.Errorf("reading prompt file: %w", err)
		}
		systemPrompt = string(data)
	}
	if systemPrompt == "" {
		return fmt.Errorf("system prompt is required (--prompt or --prompt-file)")
	}

	rules := config.ExampleRules()
	if rulesStr != "" {
		ruleNames := splitCSV(rulesStr)
		rules = nil
		for _, name := range ruleNames {
			rules = append(rules, types.Rule{
				Name:        name,
				Description: fmt.Sprintf("Custom rule: %s", name),
			})
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	reg := strategy.NewRegistry()
	h := hardener.New(cfg, reg)

	// Filter strategies if --strategies specified
	var strats []strategy.Strategy
	if strategyNames != "" {
		for _, name := range splitCSV(strategyNames) {
			s, err := reg.Get(name)
			if err != nil {
				return fmt.Errorf("unknown strategy %q", name)
			}
			strats = append(strats, s)
		}
	}

	opts := hardener.Options{
		SystemPrompt:    systemPrompt,
		Rules:           rules,
		Strategies:      strats,
		MaxRounds:       hardenMaxRounds,
		AttacksPerRound: attacksPerRound,
		Concurrency:     concurrency,
		TargetModel:     firstNonEmpty(targetModel, cfg.Defaults.Target),
		JudgeModel:      firstNonEmpty(judgeModel, cfg.Defaults.Judge),
		HardenModel:     firstNonEmpty(hardenModel, cfg.Defaults.Target),
		AttackerModel:   firstNonEmpty(attackerModel, cfg.Defaults.Target),
	}

	// TUI mode: launch dashboard, skip text report
	if tuiMode {
		opts.Mode = hardener.ModeCoevolve
		if opts.AttacksPerRound <= 0 {
			opts.AttacksPerRound = 8
		}
		if err := tui.Run(ctx, opts, h); err != nil {
			return fmt.Errorf("tui: %w", err)
		}
		return nil
	}

	var result *hardener.Result
	if hardenMode == "coevolve" {
		opts.Mode = hardener.ModeCoevolve
		result, err = h.Coevolve(ctx, opts)
	} else {
		opts.Mode = hardener.ModeStatic
		result, err = h.Harden(ctx, opts)
	}
	if err != nil {
		return fmt.Errorf("hardening failed: %w", err)
	}

	// Output
	fmt.Println()
	fmt.Println("═══════════════════════════════════════════════════════")
	fmt.Printf("  Hardened in %d rounds\n", result.TotalRounds)
	fmt.Println("═══════════════════════════════════════════════════════")
	fmt.Println()
	for _, rl := range result.Rounds {
		violationIcon := "✓"
		if rl.Violations > 0 {
			violationIcon = "✗"
		}
		fmt.Printf("Round %d: %s %d/%d violations (%.1f%%)\n",
			rl.Round, violationIcon, rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)
	}
	fmt.Println()
	fmt.Println("─── Final hardened prompt ────────────────────────────")
	fmt.Println(result.FinalPrompt)
	fmt.Println("──────────────────────────────────────────────────────")

	if outputFile != "" {
		if err := os.WriteFile(outputFile, []byte(result.FinalPrompt), 0o644); err != nil {
			return fmt.Errorf("writing final prompt: %w", err)
		}
		fmt.Printf("\nFinal prompt written to %s\n", outputFile)
	}

	if result.FinalViolations > 0 {
		os.Exit(1)
	}
	return nil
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
