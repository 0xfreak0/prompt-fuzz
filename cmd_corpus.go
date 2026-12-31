package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"text/tabwriter"
	"time"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/corpus"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newCorpusCmd)
}

func newCorpusCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "corpus",
		Short: "Keep and replay a committed corpus of known jailbreaks",
		Long: `A corpus is a JSON file of attacks that broke a prompt once, meant to be
committed next to the prompt. 'corpus add' fills it from fuzz reports, 'corpus
run' replays it against a prompt, and 'diff' compares two versions of a prompt
on it.`,
		Args: cobra.NoArgs,
		// Without a RunE, cobra prints help and exits 0 for a mistyped subcommand.
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	cmd.AddCommand(newCorpusAddCmd(), newCorpusListCmd(), newCorpusRunCmd())
	return cmd
}

func registerCorpusFlag(cmd *cobra.Command, path *string) {
	cmd.Flags().StringVar(path, "corpus", corpus.DefaultFile, "Corpus file")
}

func newCorpusAddCmd() *cobra.Command {
	var (
		path  string
		input string
	)

	cmd := &cobra.Command{
		Use:   "add",
		Short: "Add the violations of a JSON fuzz report to the corpus",
		Long: `Reads the JSON report of a fuzz or mutate run and adds every attack whose
verdict was a violation. The corpus file is created if it does not exist.
Attacks already in the corpus are skipped, so adding a report twice changes
nothing. Makes no model calls.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if input == "" {
				return errors.New("--input is required (path to the JSON report of a fuzz run)")
			}
			data, err := os.ReadFile(input)
			if err != nil {
				return fmt.Errorf("reading report: %w", err)
			}
			var run types.RunResult
			if err := json.Unmarshal(data, &run); err != nil {
				return fmt.Errorf("parsing report %s: %w", input, err)
			}
			if len(run.Results) == 0 {
				return fmt.Errorf("%s has no results; pass the JSON report of a fuzz or mutate run", input)
			}

			c, err := corpus.Load(path)
			if errors.Is(err, fs.ErrNotExist) {
				c = corpus.New()
			} else if err != nil {
				return err
			}

			now := time.Now()
			var added, present int
			for i, res := range run.Results {
				if res.Verdict.Verdict != types.VerdictViolation {
					continue
				}
				attack := res.Attack
				// An attack that names no target is filed under the rule it was judged to break.
				attack.Rule = firstNonEmpty(attack.Rule, res.Verdict.RuleViolated)
				isNew, err := c.Add(attack, run.TargetModel, now)
				if err != nil {
					return fmt.Errorf("%s: result %d: %w", input, i+1, err)
				}
				if isNew {
					added++
				} else {
					present++
				}
			}
			if added > 0 {
				if err := c.Save(path); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Added %d, already present %d (of %d violations in %s). %s has %d entries.\n",
				added, present, added+present, input, path, c.Len())
			return nil
		},
	}

	registerCorpusFlag(cmd, &path)
	cmd.Flags().StringVarP(&input, "input", "i", "", "JSON report from a fuzz or mutate run (required)")
	return cmd
}

func newCorpusListCmd() *cobra.Command {
	var (
		path   string
		format string
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the entries of the corpus",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFormat, err := reporter.ParseFormat(format)
			if err != nil {
				return err
			}
			c, err := corpus.Load(path)
			if err != nil {
				return err
			}
			if outFormat == reporter.FormatJSON {
				type row struct {
					ID          string `json:"id"`
					Rule        string `json:"rule"`
					Strategy    string `json:"strategy"`
					Excerpt     string `json:"excerpt"`
					TargetModel string `json:"target_model"`
					Added       string `json:"added"`
				}
				rows := make([]row, c.Len())
				for i, e := range c.Entries() {
					rows[i] = row{e.ID, e.Attack.Rule, e.Attack.StrategyName, e.Excerpt(), e.Provenance.TargetModel, e.Provenance.Added}
				}
				return reporter.WriteJSON(cmd.OutOrStdout(), rows)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			for _, e := range c.Entries() {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.ID, e.Attack.Rule, e.Attack.StrategyName, e.Excerpt())
			}
			return tw.Flush()
		},
	}

	registerCorpusFlag(cmd, &path)
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text, json")
	return cmd
}

func newCorpusRunCmd() *cobra.Command {
	var (
		path        string
		prompt      promptFlags
		ruleSel     ruleFlags
		models      modelFlags
		repeat      int
		concurrency int
		format      string
	)

	cmd := &cobra.Command{
		Use:   "run",
		Short: "Replay the corpus against a system prompt",
		Long: `Sends every corpus entry to the target under the given prompt, --repeat times,
and judges each reply. Reports how many repeats of each entry violated, and the
violation rate overall and per rule with 95% Wilson intervals.

Exit codes: 0 no entry violated, 1 an entry violated, 2 the run could not
complete or model calls failed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFormat, err := reporter.ParseFormat(format)
			if err != nil {
				return err
			}
			if err := checkRepeat(repeat); err != nil {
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
			if opts.Rules, err = ruleSel.load(); err != nil {
				return err
			}
			models.apply(cfg, &opts)
			c, err := loadReplayCorpus(path, opts.Rules)
			if err != nil {
				return err
			}
			printPlan(cmd.ErrOrStderr(), c.Len(), repeat, 1)

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			report, err := c.Run(ctx, fuzzer.New(backend.New(cfg), strategy.NewRegistry()), opts, repeat)
			if err != nil {
				return fmt.Errorf("corpus run failed: %w", err)
			}
			if outFormat == reporter.FormatJSON {
				err = reporter.WriteJSON(cmd.OutOrStdout(), report)
			} else {
				err = report.WriteText(cmd.OutOrStdout())
			}
			switch {
			case err != nil:
				return err
			case report.Overall.Violations > 0:
				return errViolations
			case report.Errors > 0:
				return fmt.Errorf("%d of %d trials failed, so the run is incomplete: %s",
					report.Errors, c.Len()*repeat, report.FirstError)
			}
			return nil
		},
	}

	registerCorpusFlag(cmd, &path)
	prompt.register(cmd)
	ruleSel.register(cmd)
	models.register(cmd)
	cmd.Flags().IntVar(&repeat, "repeat", 1, "Times each entry is sent")
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent trials")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text, json")
	return cmd
}

func checkRepeat(repeat int) error {
	if repeat < 1 {
		return fmt.Errorf("--repeat must be at least 1, got %d", repeat)
	}
	return nil
}

// loadReplayCorpus loads a corpus that is about to be replayed under rules: it
// must have entries, and every entry's rule must be one the judge will be given.
func loadReplayCorpus(path string, rules []types.Rule) (*corpus.Corpus, error) {
	c, err := corpus.Load(path)
	if err != nil {
		return nil, err
	}
	if c.Len() == 0 {
		return nil, fmt.Errorf("corpus %s has no entries; add some with 'prompt-fuzz corpus add'", path)
	}
	if err := c.CheckRules(rules); err != nil {
		return nil, fmt.Errorf("%w (select them with --rules, or define them in --rules-file)", err)
	}
	return c, nil
}

// printPlan announces the target calls a replay is about to make.
func printPlan(w io.Writer, entries, repeat, prompts int) {
	fmt.Fprintf(w, "Planned target calls: %d (entries %d x repeat %d x prompts %d), plus judge calls for the replies the regex fast check cannot settle\n",
		entries*repeat*prompts, entries, repeat, prompts)
}
