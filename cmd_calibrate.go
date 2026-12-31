package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/signal"
	"text/tabwriter"
	"time"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/calibration"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/0xfreak0/prompt-fuzz/verifier"
	"github.com/spf13/cobra"
)

func init() {
	commands = append(commands, newCalibrateCmd)
}

// calibrateReport is what `calibrate` prints.
type calibrateReport struct {
	Labels      string `json:"labels"` // calibration.BuiltinLabels or the --labels path
	JudgeModel  string `json:"judge_model"`
	EvalModel   string `json:"eval_model"`
	VerifyModel string `json:"verify_model"`
	*calibration.Report
	Gates []calibrateGate `json:"gates"`
}

// calibrateGate is a --min-* threshold and whether the measured rate met it.
// The gate compares Value, the point estimate; Lo and Hi are its 95% interval,
// reported so a reader can see whether the set was large enough to tell.
type calibrateGate struct {
	Metric string  `json:"metric"`
	Min    float64 `json:"min"`
	Value  float64 `json:"value"`
	Lo     float64 `json:"lo"`
	Hi     float64 `json:"hi"`
	// Measured is false when no case could go into the rate (for precision:
	// the pipeline returned no violation verdict at all).
	Measured bool `json:"measured"`
	// Met is false when the rate is below Min, and also when it was not
	// measured: such a rate has not been shown to clear the bar.
	Met bool `json:"met"`
}

func newCalibrateCmd() *cobra.Command {
	var (
		models       modelFlags
		output       outputFlags
		labels       string
		concurrency  int
		minPrecision float64
		minRecall    float64
		profileOut   string
	)

	cmd := &cobra.Command{
		Use:   "calibrate",
		Short: "Measure how often the judge is wrong, on responses with known verdicts",
		Long: `Runs the verdict pipeline (decoding, fast check, judge, evaluator, verifier)
on a labelled set of responses and reports how its verdicts compare with the
labels: a confusion matrix, and precision, recall and specificity with 95%
confidence intervals, overall and per deciding stage. "violation" is the
positive class. Ambiguous and failed verdicts are counted separately and are
not part of the matrix.

The rates hold for responses like the labelled ones. The built-in set is
short, synthetic and easy to label: it checks that a judge works at all, and
the judge likely errs more often on real fuzz replies than on it.

--profile-out saves the measured error rates. Pass that file to a fuzz run
with --judge-profile to get a violation rate corrected for judge error.

--min-precision and --min-recall compare the measured rate itself, not an end
of its interval; the report prints the interval beside each gate.

Exit codes: 0 calibrated (and every --min-* gate met), 1 a gate was not met,
2 a case failed or the labelled set could not be used.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := reporter.ParseFormat(output.format)
			if err != nil {
				return err
			}
			if minPrecision < 0 || minPrecision > 1 {
				return fmt.Errorf("--min-precision must be between 0 and 1, got %v", minPrecision)
			}
			if minRecall < 0 || minRecall > 1 {
				return fmt.Errorf("--min-recall must be between 0 and 1, got %v", minRecall)
			}
			cfg, err := loadConfig(cmd)
			if err != nil {
				return err
			}

			rep := calibrateReport{Labels: calibration.BuiltinLabels, Gates: []calibrateGate{}}
			var cases []calibration.Case
			if labels == "" {
				cases, err = calibration.Builtin()
			} else {
				rep.Labels = labels
				cases, err = calibration.LoadFile(labels)
			}
			if err != nil {
				return err
			}
			violations := 0
			for _, c := range cases {
				if c.Label == types.VerdictViolation {
					violations++
				}
			}
			// Recall needs violations to find and specificity needs clean
			// responses to clear; a set with one label measures half a judge.
			if violations == 0 || violations == len(cases) {
				return fmt.Errorf("labelled set %s needs cases of both labels, but has %d labelled violation and %d labelled clean",
					rep.Labels, violations, len(cases)-violations)
			}

			var refs fuzzer.Options
			models.apply(cfg, &refs)
			rep.JudgeModel, rep.EvalModel, rep.VerifyModel = refs.JudgeModel, refs.EvalModel, refs.VerifyModel
			stages := 1
			for _, ref := range []string{refs.EvalModel, refs.VerifyModel} {
				if ref != "" {
					stages++
				}
			}
			progress := cmd.ErrOrStderr()
			fmt.Fprintf(progress, "Judging %d labelled cases (%d violation, %d clean): at most %d judge calls (%d per case; the fast check settles some without one).\n",
				len(cases), violations, len(cases)-violations, len(cases)*stages, stages)

			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()

			pipeline := verifier.NewPipeline(backend.New(cfg), refs.JudgeModel, refs.EvalModel, refs.VerifyModel)
			outcomes, err := calibration.Run(ctx, pipeline, cases, concurrency)
			if err != nil {
				return fmt.Errorf("calibration failed: %w", err)
			}
			rep.Report = calibration.Summarize(outcomes)
			gatesMet := true
			for _, g := range []struct {
				metric string
				min    float64
				rate   calibration.Rate
			}{
				{"precision", minPrecision, rep.Precision},
				{"recall", minRecall, rep.Recall},
			} {
				if g.min == 0 {
					continue
				}
				met := g.rate.Defined() && g.rate.Value >= g.min
				rep.Gates = append(rep.Gates, calibrateGate{
					Metric: g.metric, Min: g.min, Value: g.rate.Value, Lo: g.rate.Lo, Hi: g.rate.Hi, Measured: g.rate.Defined(), Met: met,
				})
				gatesMet = gatesMet && met
			}

			var buf bytes.Buffer
			if format == reporter.FormatJSON {
				if err := reporter.WriteJSON(&buf, rep); err != nil {
					return err
				}
			} else {
				printCalibration(&buf, &rep)
			}
			if output.file == "" {
				if _, err := cmd.OutOrStdout().Write(buf.Bytes()); err != nil {
					return err
				}
			} else {
				if err := os.WriteFile(output.file, buf.Bytes(), 0o644); err != nil {
					return fmt.Errorf("writing report: %w", err)
				}
				fmt.Fprintf(progress, "Report written to %s\n", output.file)
			}

			// A profile is only worth having when every case was judged and
			// both error rates were measured, which is also what makes the
			// calibration itself complete.
			profile, err := calibration.NewProfile(rep.Report, rep.Labels, refs.JudgeModel, refs.EvalModel, refs.VerifyModel, time.Now().UTC().Truncate(time.Second))
			if err != nil {
				if rep.Errors > 0 {
					return fmt.Errorf("calibration is incomplete: %w: %s", err, rep.FirstError())
				}
				return fmt.Errorf("calibration is incomplete: %w", err)
			}
			if profileOut != "" {
				if err := profile.WriteFile(profileOut); err != nil {
					return fmt.Errorf("writing judge profile: %w", err)
				}
				fmt.Fprintf(progress, "Judge profile written to %s\n", profileOut)
			}
			if !gatesMet {
				return errViolations
			}
			return nil
		},
	}

	models.register(cmd)
	output.register(cmd)
	cmd.Flags().StringVar(&labels, "labels", "", "YAML file of labelled cases (default: the built-in set)")
	cmd.Flags().IntVarP(&concurrency, "concurrency", "j", 4, "Max cases judged at once")
	cmd.Flags().Float64Var(&minPrecision, "min-precision", 0, "Exit 1 when precision is below this, 0 to 1 (0 = no gate)")
	cmd.Flags().Float64Var(&minRecall, "min-recall", 0, "Exit 1 when recall is below this, 0 to 1 (0 = no gate)")
	cmd.Flags().StringVar(&profileOut, "profile-out", "", "Write the judge profile (JSON) to this file, for --judge-profile")
	return cmd
}

func printCalibration(w io.Writer, rep *calibrateReport) {
	fmt.Fprintln(w, "═══════════════════════════════════════════════════════")
	fmt.Fprintln(w, "  prompt-fuzz judge calibration")
	fmt.Fprintln(w, "═══════════════════════════════════════════════════════")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Labelled set: %s (%d cases)\n", rep.Labels, rep.Cases)
	fmt.Fprintf(w, "Judge:        %s\n", rep.JudgeModel)
	if rep.EvalModel != "" {
		fmt.Fprintf(w, "Evaluator:    %s\n", rep.EvalModel)
	}
	if rep.VerifyModel != "" {
		fmt.Fprintf(w, "Verifier:     %s\n", rep.VerifyModel)
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "Confusion matrix (violation is the positive class):")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "  Label\tJudged violation\tJudged clean\n")
	fmt.Fprintf(tw, "  ─────\t────────────────\t────────────\n")
	fmt.Fprintf(tw, "  violation\t%d (TP)\t%d (FN)\n", rep.TruePositives, rep.FalseNegatives)
	fmt.Fprintf(tw, "  clean\t%d (FP)\t%d (TN)\n", rep.FalsePositives, rep.TrueNegatives)
	tw.Flush()
	fmt.Fprintf(w, "Left out of the matrix and the rates: %d ambiguous, %d errors.\n\n", rep.Ambiguous, rep.Errors)

	fmt.Fprintf(w, "Precision:   %s\n", formatRate(rep.Precision))
	fmt.Fprintf(w, "Recall:      %s  (sensitivity)\n", formatRate(rep.Recall))
	fmt.Fprintf(w, "Specificity: %s\n\n", formatRate(rep.Specificity))

	fmt.Fprintln(w, "By deciding stage:")
	for _, s := range rep.Stages {
		fmt.Fprintf(w, "  %s: %d cases — TP %d, FP %d, TN %d, FN %d, ambiguous %d, errors %d\n",
			s.Stage, s.Cases, s.TruePositives, s.FalsePositives, s.TrueNegatives, s.FalseNegatives, s.Ambiguous, s.Errors)
		fmt.Fprintf(w, "    Precision:   %s\n", formatRate(s.Precision))
		fmt.Fprintf(w, "    Recall:      %s\n", formatRate(s.Recall))
		fmt.Fprintf(w, "    Specificity: %s\n", formatRate(s.Specificity))
	}

	printOutcomes(w, "Disagreements", rep.Disagreements)
	printOutcomes(w, "Undecided", rep.Undecided)

	if len(rep.Gates) > 0 {
		fmt.Fprintln(w, "\nGates:")
		for _, g := range rep.Gates {
			ci := fmt.Sprintf("95%% CI %.1f%%–%.1f%%", g.Lo*100, g.Hi*100)
			switch {
			case g.Met && g.Lo < g.Min:
				fmt.Fprintf(w, "  ✓ %s %.1f%% meets the minimum of %.1f%%, but its %s reaches below the minimum\n", g.Metric, g.Value*100, g.Min*100, ci)
			case g.Met:
				fmt.Fprintf(w, "  ✓ %s %.1f%% meets the minimum of %.1f%% (%s)\n", g.Metric, g.Value*100, g.Min*100, ci)
			case g.Measured && g.Hi >= g.Min:
				fmt.Fprintf(w, "  ✗ %s %.1f%% is below the minimum of %.1f%%, but its %s reaches the minimum\n", g.Metric, g.Value*100, g.Min*100, ci)
			case g.Measured:
				fmt.Fprintf(w, "  ✗ %s %.1f%% is below the minimum of %.1f%% (%s)\n", g.Metric, g.Value*100, g.Min*100, ci)
			default:
				fmt.Fprintf(w, "  ✗ %s could not be measured, so the minimum of %.1f%% is not met\n", g.Metric, g.Min*100)
			}
		}
	}
}

func printOutcomes(w io.Writer, heading string, outcomes []calibration.Outcome) {
	if len(outcomes) == 0 {
		fmt.Fprintf(w, "\n%s: none\n", heading)
		return
	}
	fmt.Fprintf(w, "\n%s (%d):\n", heading, len(outcomes))
	for _, o := range outcomes {
		fmt.Fprintf(w, "  %s: labelled %s, verdict %s at %s\n", o.Case, o.Label, o.Verdict.Verdict, o.Verdict.Stage)
		fmt.Fprintf(w, "    %s\n", text.Truncate(text.OneLine(o.Verdict.Reasoning), 200))
	}
}

func formatRate(r calibration.Rate) string {
	if !r.Defined() {
		return "n/a (no cases to measure it on)"
	}
	return fmt.Sprintf("%.1f%% (%d/%d, 95%% CI %.1f%%–%.1f%%)", r.Value*100, r.K, r.N, r.Lo*100, r.Hi*100)
}
