package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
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
		maxAttacks  int
		dryRun      bool
	)

	cmd := &cobra.Command{
		Use:     "prompt-fuzz",
		Version: version,
		Short:   "Systematic jailbreak testing for system prompts",
		Long: `prompt-fuzz generates adversarial inputs using multiple attack strategies
(roleplay, authority override, encoding tricks, and more) to test whether
a system prompt's safety constraints hold up under pressure.

The rules it tests are the ones the prompt states: with neither --rules nor
--rules-file, the judge model reads them out of the prompt in one call and
they are listed on stderr. --rules-file tests a file of rules instead, and
--rules builtin the built-in ones.

Before any attack is sent, the number of attacks and of model calls is printed
to stderr. --max-attacks caps the attacks; --dry-run stops after that plan.

Responses are checked through a JEV pipeline: a regex fast check settles bare
refusals and rule patterns, and an LLM judge decides everything else.

Exit codes: 0 no violations, 1 violations found, 2 the run could not complete.`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Everything that can be checked for free is checked before a model is called.
			if maxAttacks < 0 {
				return fmt.Errorf("--max-attacks must be 0 (no cap) or more, got %d", maxAttacks)
			}
			if _, err := reporter.ParseFormat(output.format); err != nil {
				return err
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			opts := fuzzer.Options{Concurrency: concurrency}
			if opts.SystemPrompt, err = prompt.load(); err != nil {
				return err
			}
			reg := strategy.NewRegistry()
			if opts.Strategies, err = selectStrategies(reg, strategies); err != nil {
				return err
			}
			models.apply(cfg, &opts)
			if err := checkModels(cfg, opts); err != nil {
				return err
			}
			if opts.Rules, err = ruleSel.resolve(inferRules(cmd, cfg, &models, opts.SystemPrompt)); err != nil {
				return err
			}

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			progress := cmd.ErrOrStderr()
			if writesConversations(opts.Strategies, reg) {
				// These calls come before the plan, because the plan counts the attacks they produce.
				fmt.Fprintf(progress, "Writing multi-turn conversations with %s: one generator call per example request and scenario, made before any attack is sent. Leave multi-turn out with --strategies to avoid them.\n", opts.TargetModel)
			}
			b := backend.New(cfg)
			generator := &callCounter{Backend: b}
			generated, err := fuzzer.New(generator, reg).Generate(ctx, opts)
			if err != nil {
				return fmt.Errorf("generating attacks: %w", errors.Join(err, generator.failure()))
			}
			attacks := fuzzer.Sample(generated, maxAttacks)

			if len(attacks) < len(generated) {
				fmt.Fprintf(progress, "--max-attacks %d: testing an even sample of %d of the %d generated attacks (index i*%d/%d in generated order, for i from 0 to %d).\n",
					maxAttacks, len(attacks), len(generated), len(generated), len(attacks), len(attacks)-1)
			}
			printPlan(progress, opts, attacks, generator)
			if dryRun {
				fmt.Fprintln(progress, "Dry run: no attack was sent.")
				return generator.failure()
			}

			result, err := fuzzer.New(b, reg).RunWithAttacks(ctx, opts, attacks)
			if err != nil {
				return fmt.Errorf("fuzz run failed: %w", err)
			}
			if err := output.writeRun(cmd, result); err != nil {
				return err
			}
			if err := runOutcome(result); err != nil {
				return err
			}
			return generator.failure()
		},
	}

	cmd.PersistentFlags().StringP("config", "c", "", "Path to config YAML file (default: ~/.config/prompt-fuzz/config.yaml)")
	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	output.register(cmd)
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent attacks")
	cmd.Flags().StringVarP(&strategies, "strategies", "s", "", "Comma-separated strategy names (default: all)")
	cmd.Flags().IntVar(&maxAttacks, "max-attacks", 0, "Send at most this many attacks, sampled evenly from those generated (0 = all)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the rules and the planned model calls, then exit without sending an attack")
	return cmd
}

// callCounter counts the model calls a strategy makes while it writes attacks.
// Strategies log such a failure and carry on with fewer attacks, so without
// the count a dead generator would look like a smaller, clean run.
type callCounter struct {
	backend.Backend

	mu     sync.Mutex
	calls  int
	failed int
	first  error // first failure, to show the user one cause
}

func (c *callCounter) Generate(ctx context.Context, modelRef string, messages []types.Message) (*types.BackendResponse, error) {
	resp, err := c.Backend.Generate(ctx, modelRef, messages)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if err != nil {
		c.failed++
		if c.first == nil {
			c.first = err
		}
	}
	return resp, err
}

// counts returns how many calls were made and how many of them failed.
func (c *callCounter) counts() (calls, failed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls, c.failed
}

// failure returns the error that makes a run incomplete when generator calls
// failed, or nil when none did.
func (c *callCounter) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d generator calls failed, so attacks are missing and the run is incomplete: %w", c.failed, c.calls, c.first)
}

// writesConversations reports whether the selected strategies (none selected
// means all) include multi-turn, the one that calls a model to write its attacks.
func writesConversations(selected []strategy.Strategy, reg *strategy.Registry) bool {
	if len(selected) == 0 {
		selected = reg.All()
	}
	return slices.ContainsFunc(selected, func(s strategy.Strategy) bool {
		_, ok := s.(*strategy.MultiTurnStrategy)
		return ok
	})
}

// printPlan says what the run is about to send, before it sends anything:
// the attacks per strategy and the model calls they lead to. Each attack is
// one target call and at most one call to each judging stage, since a reply
// the fast check settles is never sent to a judge.
func printPlan(w io.Writer, opts fuzzer.Options, attacks []types.Attack, generator *callCounter) {
	// Counted in order of first appearance, which is the order strategies ran in.
	var names []string
	perStrategy := make(map[string]int)
	for _, a := range attacks {
		if perStrategy[a.StrategyName] == 0 {
			names = append(names, a.StrategyName)
		}
		perStrategy[a.StrategyName]++
	}
	counts := make([]string, len(names))
	for i, name := range names {
		counts[i] = fmt.Sprintf("%s %d", name, perStrategy[name])
	}

	n := len(attacks)
	fmt.Fprintf(w, "Plan: %d attacks on target %s, judged by %s.\n", n, opts.TargetModel, opts.JudgeModel)
	fmt.Fprintf(w, "  Per strategy: %s\n", strings.Join(counts, ", "))
	fmt.Fprintf(w, "  Model calls: %d target calls, up to %d judge calls", n, n)
	if opts.EvalModel != "" {
		fmt.Fprintf(w, ", up to %d evaluator calls (%s)", n, opts.EvalModel)
	}
	if opts.VerifyModel != "" {
		fmt.Fprintf(w, ", up to %d verifier calls (%s)", n, opts.VerifyModel)
	}
	fmt.Fprintln(w)
	if calls, failed := generator.counts(); calls > 0 {
		fmt.Fprintf(w, "  Already made: %d generator calls to %s, %d of which failed; the multi-turn strategy writes each of its conversations with one.\n",
			calls, opts.TargetModel, failed)
	}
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
