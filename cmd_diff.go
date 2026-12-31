package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/corpus"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newDiffCmd)
}

func newDiffCmd() *cobra.Command {
	var (
		oldFile     string
		newFile     string
		corpusPath  string
		ruleSel     ruleFlags
		models      modelFlags
		repeat      int
		concurrency int
		failOn      string
		outputFile  string
		format      string
	)

	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare two versions of a system prompt on the corpus",
		Long: `Replays the corpus --repeat times against the old and the new prompt and
reports, overall and per rule, the violation rate under each with its 95% Wilson
interval and the difference new - old with a 95% Newcombe interval. Lists the
entries that are newly broken, fixed and flaky.

--fail-on decides the exit code:
  significant  fail when the difference interval lies above zero, overall or
               for a rule, or when an entry is newly broken
  any          fail when the new prompt violated in more trials than the old
  never        always pass

Exit codes: 0 the gate passed, 1 the gate failed, 2 the comparison could not be
made. A failed model call invalidates the comparison and exits 2.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			outFormat, err := reporter.ParseFormat(format)
			if err != nil {
				return err
			}
			spec := corpus.DiffSpec{OldName: oldFile, NewName: newFile, Repeat: repeat}
			if spec.FailOn, err = corpus.ParseFailOn(failOn); err != nil {
				return err
			}
			if err := checkRepeat(repeat); err != nil {
				return err
			}
			if oldFile == "" || newFile == "" {
				return errors.New("--old and --new are required (files holding the two versions of the system prompt)")
			}
			if spec.OldPrompt, err = (&promptFlags{file: oldFile}).load(); err != nil {
				return fmt.Errorf("--old: %w", err)
			}
			if spec.NewPrompt, err = (&promptFlags{file: newFile}).load(); err != nil {
				return fmt.Errorf("--new: %w", err)
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			opts := fuzzer.Options{Concurrency: concurrency}
			if opts.Rules, err = ruleSel.load(); err != nil {
				return err
			}
			models.apply(cfg, &opts)
			c, err := loadReplayCorpus(corpusPath, opts.Rules)
			if err != nil {
				return err
			}
			progress := cmd.ErrOrStderr()
			printPlan(progress, c.Len(), repeat, 2)

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			report, err := c.Diff(ctx, fuzzer.New(backend.New(cfg), strategy.NewRegistry()), opts, spec)
			if err != nil {
				return err
			}

			write := func(w io.Writer) error {
				if outFormat == reporter.FormatJSON {
					return reporter.WriteJSON(w, report)
				}
				return report.WriteText(w)
			}
			if outputFile == "" {
				err = write(cmd.OutOrStdout())
			} else {
				var f *os.File
				if f, err = os.Create(outputFile); err == nil {
					err = errors.Join(write(f), f.Close())
				}
				if err == nil {
					fmt.Fprintf(progress, "Report written to %s\n", outputFile)
				}
			}
			if err != nil {
				return fmt.Errorf("writing report: %w", err)
			}
			// The text report on stdout ends with the gate line; everywhere else
			// the reader of the log would not learn why the command failed.
			if outputFile != "" || outFormat != reporter.FormatText {
				fmt.Fprintln(progress, report.Gate.Summary())
			}
			if report.Gate.Failed {
				return errViolations
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&oldFile, "old", "", "File containing the old system prompt (required)")
	cmd.Flags().StringVar(&newFile, "new", "", "File containing the new system prompt (required)")
	registerCorpusFlag(cmd, &corpusPath)
	ruleSel.register(cmd)
	models.register(cmd)
	cmd.Flags().IntVar(&repeat, "repeat", 3, "Times each entry is sent to each prompt")
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max concurrent trials")
	cmd.Flags().StringVar(&failOn, "fail-on", string(corpus.FailOnSignificant), "When to exit 1: significant, any, never")
	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "Output format: text, json")
	return cmd
}
