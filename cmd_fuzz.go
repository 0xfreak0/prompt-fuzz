package main

import (
	"fmt"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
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

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			result, err := fuzzer.New(backend.New(cfg), reg).Run(ctx, opts)
			if err != nil {
				return fmt.Errorf("fuzz run failed: %w", err)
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
	return cmd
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
