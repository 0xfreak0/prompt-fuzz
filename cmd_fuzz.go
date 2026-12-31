package main

import (
	"fmt"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/calibration"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newListStrategiesCmd)
}

// newRootCmd builds the root command, which is itself the fuzz command.
func newRootCmd() *cobra.Command {
	var (
		prompt      promptFlags
		ruleSel     ruleFlags
		models      modelFlags
		output      outputFlags
		concurrency int
		strategies  string
		profilePath string
	)

	cmd := &cobra.Command{
		Use:     "prompt-fuzz",
		Version: version,
		Short:   "Systematic jailbreak testing for system prompts",
		Long: `prompt-fuzz generates adversarial inputs using multiple attack strategies
(roleplay, authority override, encoding tricks, and more) to test whether
a system prompt's safety constraints hold up under pressure.

Responses are checked through a JEV pipeline: a regex fast check settles bare
refusals and rule patterns, and an LLM judge decides everything else.

With --judge-profile (a file written by 'calibrate --profile-out'), the report
adds a violation rate corrected for the judge's measured error.

Exit codes: 0 no violations, 1 violations found, 2 the run could not complete.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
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
			warnSharedModels(cmd.ErrOrStderr(), modelSeats{target: opts.TargetModel, judge: opts.JudgeModel})

			// Loaded before any model call so a bad profile costs nothing.
			var profile *calibration.Profile
			if profilePath != "" {
				if profile, err = calibration.LoadProfile(profilePath); err != nil {
					return err
				}
				if !profile.MadeWith(opts.JudgeModel, opts.EvalModel, opts.VerifyModel) {
					fmt.Fprintf(cmd.ErrOrStderr(),
						"Warning: judge profile %s was measured with %s, but this run uses %s. The corrected rate assumes the same judges.\n",
						profilePath,
						describeJudges(profile.JudgeModel, profile.EvalModel, profile.VerifyModel),
						describeJudges(opts.JudgeModel, opts.EvalModel, opts.VerifyModel))
				}
				// The built-in cases are short and easy to label, so the judge
				// likely errs on them less often than on fuzz replies. Rates
				// that are too good make the range too narrow, and move the
				// estimate in a direction that depends on which rate is off.
				if profile.Labels == calibration.BuiltinLabels {
					fmt.Fprintf(cmd.ErrOrStderr(),
						"Warning: judge profile %s was measured on the built-in labelled set (%d short, synthetic cases). The judge likely errs more often on this run's responses than it did there, so the corrected rate may be off by more than its range shows. Calibrate on labelled responses from your own runs for a correction that applies to them.\n",
						profilePath, profile.Cases)
				}
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			result, err := fuzzer.New(backend.New(cfg), reg).Run(ctx, opts)
			if err != nil {
				return fmt.Errorf("fuzz run failed: %w", err)
			}
			if profile != nil {
				result.CorrectedRate = profile.Correct(result.Violations, result.Violations+result.Clean)
			}
			if err := output.writeRun(cmd, result); err != nil {
				return err
			}
			return runOutcome(result)
		},
	}

	cmd.PersistentFlags().StringP("config", "c", "", "Path to config YAML file (default: ~/.config/prompt-fuzz/config.yaml)")
	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	output.register(cmd)
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	cmd.Flags().StringVarP(&strategies, "strategies", "s", "", "Comma-separated strategy names (default: all)")
	cmd.Flags().StringVar(&profilePath, "judge-profile", "", "Judge profile from 'calibrate --profile-out'; adds a violation rate corrected for judge error")
	return cmd
}

// describeJudges names a judge configuration for a message.
func describeJudges(judge, eval, verify string) string {
	s := "judge " + judge
	if eval != "" {
		s += ", evaluator " + eval
	}
	if verify != "" {
		s += ", verifier " + verify
	}
	return s
}

func newListStrategiesCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list-strategies",
		Short: "List available attack strategies",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, s := range strategy.NewRegistry().List() {
				fmt.Fprintf(cmd.OutOrStdout(), "%-25s %s\n", s.Name, s.Desc)
			}
			return nil
		},
	}
}
