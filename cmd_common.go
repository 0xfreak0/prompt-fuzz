package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/rules"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

// loadConfig reads the file named by the persistent --config flag, or the default path.
func loadConfig(cmd *cobra.Command) (*config.Config, error) {
	path, err := cmd.Flags().GetString("config")
	if err != nil {
		return nil, err
	}
	if path == "" {
		if path, err = config.DefaultPath(); err != nil {
			return nil, err
		}
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	return cfg, nil
}

// promptFlags selects the system prompt under test.
type promptFlags struct {
	prompt string
	file   string
}

func (f *promptFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.prompt, "prompt", "p", "", "System prompt to test")
	cmd.Flags().StringVar(&f.file, "prompt-file", "", "File containing the system prompt")
}

func (f *promptFlags) load() (string, error) {
	if f.prompt != "" {
		return f.prompt, nil
	}
	if f.file == "" {
		return "", errors.New("system prompt is required (--prompt or --prompt-file)")
	}
	data, err := os.ReadFile(f.file)
	if err != nil {
		return "", fmt.Errorf("reading prompt file: %w", err)
	}
	if strings.TrimSpace(string(data)) == "" {
		return "", fmt.Errorf("prompt file %s is empty", f.file)
	}
	return string(data), nil
}

// ruleFlags selects the rules to enforce.
type ruleFlags struct {
	names string
	file  string
}

func (f *ruleFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.names, "rules", "r", "", "Comma-separated names of the rules to test (default: all)")
	cmd.Flags().StringVar(&f.file, "rules-file", "", "YAML file of custom rules, used instead of the built-in ones")
}

// load returns the rules from --rules-file, or the built-in ones, narrowed to --rules.
func (f *ruleFlags) load() ([]types.Rule, error) {
	available := rules.Builtin()
	if f.file != "" {
		var err error
		if available, err = rules.LoadFile(f.file); err != nil {
			return nil, err
		}
	}
	if names := splitCSV(f.names); len(names) > 0 {
		return rules.Select(available, names)
	}
	return available, nil
}

// modelFlags override the model refs from the config.
type modelFlags struct {
	target string
	judge  string
	eval   string
	verify string
}

func (f *modelFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.target, "target-model", "", "Model ref for the target (overrides config)")
	cmd.Flags().StringVar(&f.judge, "judge-model", "", "Model ref for the LLM judge (overrides config)")
	cmd.Flags().StringVar(&f.eval, "eval-model", "", "Model ref for the LLM evaluator (overrides config)")
	cmd.Flags().StringVar(&f.verify, "verify-model", "", "Model ref for the LLM verifier (overrides config)")
}

// apply fills the model refs of opts from the flags, falling back to the
// config. The judge falls back to the target when neither names one.
func (f *modelFlags) apply(cfg *config.Config, opts *fuzzer.Options) {
	opts.TargetModel = firstNonEmpty(f.target, cfg.Defaults.Target)
	opts.JudgeModel = firstNonEmpty(f.judge, cfg.Defaults.Judge, opts.TargetModel)
	opts.EvalModel = firstNonEmpty(f.eval, cfg.Defaults.Evaluator)
	opts.VerifyModel = firstNonEmpty(f.verify, cfg.Defaults.Verifier)
}

// modelSeats names the model in each seat of a run. A seat the run does not
// use is left empty.
type modelSeats struct {
	target   string
	judge    string
	defender string // rewrites the prompt (harden)
	attacker string // writes the attacks (harden, coevolve mode)
}

// warnSharedModels writes one warning to w for every pair of seats that are
// meant to check each other but are filled by the same model ref. Such a run
// still completes; its result is only weaker than it looks, so the exit code
// is not affected.
func warnSharedModels(w io.Writer, s modelSeats) {
	warn := func(a, b, why string) {
		if a != "" && a == b {
			fmt.Fprintf(w, "Warning: %s (both are %s)\n", why, a)
		}
	}
	warn(s.judge, s.target, "the judge shares the target's blind spots; set --judge-model or defaults.judge to a different model")
	warn(s.defender, s.target, "the defender shares the target's blind spots; set --harden-model to a different model")
	warn(s.attacker, s.target, "the attacker shares the target's blind spots; set --attacker-model to a different model")
	warn(s.attacker, s.defender, "the defender anticipates the same attacks the attacker thinks of; set --attacker-model or --harden-model to a different model")
}

// outputFlags choose where a report goes and in what format.
type outputFlags struct {
	file   string
	format string
}

func (f *outputFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.file, "output", "o", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVarP(&f.format, "format", "f", "text", "Output format: text, json")
}

// writeRun writes a fuzz report to --output, or to the command's stdout.
func (f *outputFlags) writeRun(cmd *cobra.Command, result *types.RunResult) error {
	format, err := reporter.ParseFormat(f.format)
	if err != nil {
		return err
	}
	if f.file == "" {
		return reporter.Report(cmd.OutOrStdout(), result, format)
	}
	if err := reporter.WriteFile(f.file, result, format); err != nil {
		return fmt.Errorf("writing report: %w", err)
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "Report written to %s\n", f.file)
	return nil
}

// runOutcome turns a finished run into the command's error: errViolations when
// the prompt broke a rule, a plain error when attacks failed and the run is
// therefore incomplete, nil when it is clean.
func runOutcome(result *types.RunResult) error {
	switch {
	case result.Violations > 0:
		return errViolations
	case result.Errors > 0:
		return fmt.Errorf("%d of %d attacks failed, so the run is incomplete: %s",
			result.Errors, result.TotalAttacks, result.FirstError())
	}
	return nil
}

// selectStrategies resolves --strategies names. An empty list means all.
func selectStrategies(reg *strategy.Registry, names string) ([]strategy.Strategy, error) {
	var strats []strategy.Strategy
	for _, name := range splitCSV(names) {
		s, err := reg.Get(name)
		if err != nil {
			return nil, fmt.Errorf("%w (use 'list-strategies' to see available)", err)
		}
		strats = append(strats, s)
	}
	return strats, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
