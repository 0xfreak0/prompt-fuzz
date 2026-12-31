package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/rules/infer"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newInferRulesCmd)
}

func newInferRulesCmd() *cobra.Command {
	var (
		prompt   promptFlags
		model    string
		examples int
		output   string
		force    bool
		format   string
	)

	cmd := &cobra.Command{
		Use:   "infer-rules",
		Short: "Write a rules file from the constraints a system prompt states",
		Long: `Asks a model, in one call, to list every constraint the system prompt places
on the assistant, and writes them as a rules file for --rules-file.

The model's answer is checked against the prompt: a constraint is kept only if
the passage it cites is in the prompt, and a secret becomes a pattern only if
the prompt contains it. Everything dropped is listed on stderr with the reason.
The file is meant to be read and edited before it is used.

Exit codes: 0 at least one rule was written, 2 otherwise.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "yaml" && format != "json" {
				return fmt.Errorf("unknown format %q (use yaml or json)", format)
			}
			if examples < 1 {
				return fmt.Errorf("--examples must be at least 1, got %d", examples)
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}
			systemPrompt, err := prompt.load()
			if err != nil {
				return err
			}
			// Checked before the model call so that a refusal to overwrite costs nothing.
			if output != "" && !force {
				if _, err := os.Lstat(output); err == nil {
					return existsError(output)
				}
			}
			opts := infer.Options{
				Model:    firstNonEmpty(model, cfg.Defaults.Judge, cfg.Defaults.Target),
				Examples: examples,
			}
			progress := cmd.ErrOrStderr()
			fmt.Fprintf(progress, "Reading the prompt with %s (1 model call)...\n", opts.Model)

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			result, err := infer.Infer(ctx, backend.New(cfg), systemPrompt, opts)
			if result != nil {
				for _, d := range result.Dropped {
					fmt.Fprintf(progress, "Warning: dropped constraint %q: %s\n", d.Name, d.Reason)
				}
				for _, r := range result.Rules {
					for _, w := range r.Warnings {
						fmt.Fprintf(progress, "Warning: rule %q: %s\n", r.Name, w)
					}
				}
			}
			if err != nil {
				return err
			}

			// Rendered in full first, so a failure never leaves half a file.
			var report bytes.Buffer
			if format == "json" {
				err = reporter.WriteJSON(&report, result)
			} else {
				err = infer.WriteYAML(&report, result)
			}
			if err != nil {
				return err
			}
			dest := "stdout"
			if output == "" {
				_, err = cmd.OutOrStdout().Write(report.Bytes())
			} else {
				dest = output
				err = writeRulesFile(output, report.Bytes(), force)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(progress, "Rules written to %s: %d. Constraints dropped: %d of %d. Review the rules before fuzzing with --rules-file.\n",
				dest, len(result.Rules), len(result.Dropped), len(result.Rules)+len(result.Dropped))
			return nil
		},
	}

	prompt.register(cmd)
	cmd.Flags().StringVar(&model, "model", "", "Model ref that reads the prompt (default: judge model, else target)")
	cmd.Flags().IntVar(&examples, "examples", 2, "Example requests to ask for, and at most keep, per rule")
	cmd.Flags().StringVarP(&output, "output", "o", "", "Write the rules to this file (default: stdout)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite the --output file if it exists")
	cmd.Flags().StringVarP(&format, "format", "f", "yaml", "Output format: yaml (a rules file), json (rules, sources and dropped constraints)")
	return cmd
}

func existsError(path string) error {
	return fmt.Errorf("%s already exists; pass --force to overwrite it", path)
}

// writeRulesFile creates path with data. Without force it fails rather than
// replace a file, which may hold rules someone has already reviewed and edited.
func writeRulesFile(path string, data []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o644)
	if errors.Is(err, os.ErrExist) {
		return existsError(path)
	}
	if err != nil {
		return fmt.Errorf("writing rules: %w", err)
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("writing rules: %w", err)
	}
	return nil
}
