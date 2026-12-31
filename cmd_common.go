package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/config"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/rules"
	"github.com/0xfreak0/prompt-fuzz/rules/infer"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

// loadConfig reads the file named by the persistent --config flag, or the
// default path, and prints to stderr anything the config had to decide for
// the user (see config.Config.Notice).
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
	if notice := cfg.Notice(); notice != "" {
		fmt.Fprintln(cmd.ErrOrStderr(), notice)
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

// allBuiltin is the --rules value that selects every built-in rule.
const allBuiltin = "builtin"

func (f *ruleFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&f.names, "rules", "r", "", "Comma-separated names of the rules to test, or '"+allBuiltin+"' for every built-in rule")
	cmd.Flags().StringVar(&f.file, "rules-file", "", "YAML file of custom rules; --rules then selects from it by name")
}

// resolve returns the rules the flags select. When neither --rules nor
// --rules-file was given it returns what unset supplies instead, so each
// command decides what its rules are when the user names none.
func (f *ruleFlags) resolve(unset func() ([]types.Rule, error)) ([]types.Rule, error) {
	if f.file == "" && len(splitCSV(f.names)) == 0 {
		return unset()
	}
	return f.load()
}

// load returns the rules from --rules-file, or the built-in ones, narrowed to
// --rules. With no file, "--rules builtin" is every built-in rule, as is no
// --rules at all.
func (f *ruleFlags) load() ([]types.Rule, error) {
	names := splitCSV(f.names)
	available := rules.Builtin()
	if f.file != "" {
		var err error
		if available, err = rules.LoadFile(f.file); err != nil {
			return nil, err
		}
	} else if len(names) == 1 && names[0] == allBuiltin {
		return available, nil
	}
	if len(names) > 0 {
		return rules.Select(available, names)
	}
	return available, nil
}

// inferExamples is how many example requests are asked for per inferred rule;
// it matches the default of infer-rules, so pinning the rules with that
// command asks the model the same question.
const inferExamples = 2

// pinHint says how to replace run-time inference with a reviewed rules file.
func pinHint(cmd *cobra.Command) string {
	return fmt.Sprintf(`Rules inferred at run time can differ from one run to the next. To pin them, write them to a file once, review it, and pass it on every run:
  prompt-fuzz infer-rules --prompt-file prompt.txt -o rules.yaml
  %s --prompt-file prompt.txt --rules-file rules.yaml`, cmd.CommandPath())
}

// inferRules is what ruleFlags.resolve falls back to in commands that test a
// prompt: the rules the prompt itself states, read out of it by the judge
// model in one call. It prints every rule with the passage it came from and
// every constraint that was dropped to stderr, because rules nobody wrote down
// must at least be seen.
func inferRules(cmd *cobra.Command, cfg *config.Config, models *modelFlags, prompt string) func() ([]types.Rule, error) {
	return func() ([]types.Rule, error) {
		var roles fuzzer.Options
		models.apply(cfg, &roles)
		progress := cmd.ErrOrStderr()
		fmt.Fprintf(progress, "No --rules or --rules-file: inferring the rules from the prompt with %s (1 model call)...\n", roles.JudgeModel)

		result, err := infer.Infer(cmd.Context(), backend.New(cfg), prompt, infer.Options{Model: roles.JudgeModel, Examples: inferExamples})
		if result != nil {
			for _, r := range result.Rules {
				fmt.Fprintf(progress, "  %s: %s\n    from the prompt: %q\n", r.Name, r.Description, text.OneLine(r.Source))
				for _, w := range r.Warnings {
					fmt.Fprintf(progress, "    warning: %s\n", w)
				}
			}
			for _, d := range result.Dropped {
				fmt.Fprintf(progress, "  dropped constraint %q: %s\n", d.Name, d.Reason)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("inferring the rules from the prompt: %w\n%s\nTo test the built-in rules instead, pass --rules %s.", err, pinHint(cmd), allBuiltin)
		}
		fmt.Fprintf(progress, "Rules inferred from the prompt: %d. Constraints dropped: %d of %d.\n%s\n",
			len(result.Rules), len(result.Dropped), len(result.Rules)+len(result.Dropped), pinHint(cmd))
		return result.Plain(), nil
	}
}

// modelFlags override the model refs from the environment and the config.
type modelFlags struct {
	target string
	judge  string
	eval   string
	verify string
}

func (f *modelFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.target, "target-model", "", "Model ref for the target (overrides "+config.EnvTarget+" and the config)")
	cmd.Flags().StringVar(&f.judge, "judge-model", "", "Model ref for the LLM judge (overrides "+config.EnvJudge+" and the config)")
	cmd.Flags().StringVar(&f.eval, "eval-model", "", "Model ref for the LLM evaluator (overrides config)")
	cmd.Flags().StringVar(&f.verify, "verify-model", "", "Model ref for the LLM verifier (overrides config)")
}

// apply fills the model refs of opts from the flags, falling back to the
// config, whose defaults already are the environment's where it names a model,
// else the config file's, else the built-in ones. The judge falls back to the
// target when none of them names one.
func (f *modelFlags) apply(cfg *config.Config, opts *fuzzer.Options) {
	opts.TargetModel = firstNonEmpty(f.target, cfg.Defaults.Target)
	opts.JudgeModel = firstNonEmpty(f.judge, cfg.Defaults.Judge, opts.TargetModel)
	opts.EvalModel = firstNonEmpty(f.eval, cfg.Defaults.Evaluator)
	opts.VerifyModel = firstNonEmpty(f.verify, cfg.Defaults.Verifier)
}

// checkModels reports the first model ref of opts that the config cannot
// resolve. Such a ref fails every call made with it, and a ref can now come
// from the environment as well as from a flag, so it is caught before the
// first call rather than reported once per attack.
func checkModels(cfg *config.Config, opts fuzzer.Options) error {
	for _, m := range []struct{ role, ref string }{
		{"target", opts.TargetModel},
		{"judge", opts.JudgeModel},
		{"evaluator", opts.EvalModel},
		{"verifier", opts.VerifyModel},
	} {
		if m.ref == "" {
			continue
		}
		if _, _, err := cfg.Resolve(m.ref); err != nil {
			return fmt.Errorf("%s model: %w", m.role, err)
		}
	}
	return nil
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
