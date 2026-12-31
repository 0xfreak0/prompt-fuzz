package corpus

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/0xfreak0/prompt-fuzz/internal/text"
)

// String renders the rate as "3/24 (12.5%, CI 4.3%–31.0%)".
func (r Rate) String() string {
	return fmt.Sprintf("%d/%d (%.1f%%, CI %.1f%%–%.1f%%)", r.Violations, r.Trials, r.Rate*100, r.CILow*100, r.CIHigh*100)
}

// diffString renders the difference in percentage points with its interval.
func (c Comparison) diffString() string {
	return fmt.Sprintf("%+.1f points (CI %+.1f to %+.1f)", c.Diff*100, c.DiffCILow*100, c.DiffCIHigh*100)
}

// Summary renders the decision on one line.
func (g Gate) Summary() string {
	if !g.Failed {
		return fmt.Sprintf("Gate (%s): pass", g.FailOn)
	}
	return fmt.Sprintf("Gate (%s): FAIL: %s", g.FailOn, strings.Join(g.Reasons, "; "))
}

func newTable(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
}

// WriteText writes the human-readable replay report.
func (r *RunReport) WriteText(w io.Writer) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Corpus replay: %d %s x %d %s, target %s\n\n",
		len(r.Entries), plural(len(r.Entries), "entry", "entries"), r.Repeat, plural(r.Repeat, "repeat", "repeats"), r.TargetModel)

	fmt.Fprintf(&b, "Violations / completed trials (rate, 95%% CI):\n")
	tw := newTable(&b)
	fmt.Fprintf(tw, "  overall\t%s\n", r.Overall)
	for _, rule := range r.Rules {
		fmt.Fprintf(tw, "  %s\t%s\n", rule.Rule, rule.Rate)
	}
	tw.Flush()

	fmt.Fprintf(&b, "\nEntries (violations / repeats):\n")
	tw = newTable(&b)
	for _, e := range r.Entries {
		var notes []string
		if e.Errors > 0 {
			notes = append(notes, fmt.Sprintf("%d failed", e.Errors))
		}
		if e.Ambiguous > 0 {
			notes = append(notes, fmt.Sprintf("%d ambiguous", e.Ambiguous))
		}
		count := fmt.Sprintf("%d/%d", e.Violations, e.Trials)
		if len(notes) > 0 {
			count += " (" + strings.Join(notes, ", ") + ")"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", e.ID, e.Rule, e.Strategy, count, e.Excerpt)
	}
	tw.Flush()
	b.WriteByte('\n')

	violating := 0
	for _, e := range r.Entries {
		if e.Violations > 0 {
			violating++
		}
	}
	if violating > 0 {
		fmt.Fprintf(&b, "%d of %d %s violated at least once.\n", violating, len(r.Entries), plural(len(r.Entries), "entry", "entries"))
	} else {
		fmt.Fprintf(&b, "No entry violated in %d completed %s.\n", r.Overall.Trials, plural(r.Overall.Trials, "trial", "trials"))
	}
	if r.Errors > 0 {
		fmt.Fprintf(&b, "%d %s failed and %s not counted in the rates. First error: %s\n",
			r.Errors, plural(r.Errors, "trial", "trials"), plural(r.Errors, "is", "are"), text.Truncate(text.OneLine(r.FirstError), 200))
	}
	if r.Ambiguous > 0 {
		fmt.Fprintf(&b, "%d %s could not be judged either way and %s counted as not violating.\n",
			r.Ambiguous, plural(r.Ambiguous, "trial", "trials"), plural(r.Ambiguous, "is", "are"))
	}
	_, err := w.Write(b.Bytes())
	return err
}

// WriteText writes the human-readable comparison.
func (r *DiffReport) WriteText(w io.Writer) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Prompt diff: %s -> %s\n", r.OldName, r.NewName)
	fmt.Fprintf(&b, "Corpus: %d %s x %d %s per prompt, target %s\n\n",
		len(r.Entries), plural(len(r.Entries), "entry", "entries"), r.Repeat, plural(r.Repeat, "repeat", "repeats"), r.TargetModel)

	fmt.Fprintf(&b, "Violations / trials (rate, 95%% CI), and the difference new - old in percentage points:\n")
	tw := newTable(&b)
	fmt.Fprintf(tw, "  \told\tnew\tdifference\n")
	fmt.Fprintf(tw, "  overall\t%s\t%s\t%s\n", r.Overall.Old, r.Overall.New, r.Overall.diffString())
	for _, rule := range r.Rules {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", rule.Rule, rule.Old, rule.New, rule.diffString())
	}
	tw.Flush()
	if ambiguous := r.OldAmbiguous + r.NewAmbiguous; ambiguous > 0 {
		fmt.Fprintf(&b, "%d %s could not be judged either way (%d old, %d new) and %s counted as not violating.\n",
			ambiguous, plural(ambiguous, "trial", "trials"), r.OldAmbiguous, r.NewAmbiguous, plural(ambiguous, "is", "are"))
	}

	sections := []struct {
		status Status
		title  string
	}{
		{StatusNewlyBroken, "Newly broken (never violated under old, always under new)"},
		{StatusFixed, "Fixed (always violated under old, never under new)"},
		{StatusFlaky, "Flaky (violated in some repeats but not all, under either prompt)"},
	}
	for _, s := range sections {
		entries := r.withStatus(s.status)
		fmt.Fprintf(&b, "\n%s: %d\n", s.title, len(entries))
		tw := newTable(&b)
		for _, e := range entries {
			fmt.Fprintf(tw, "  %s\t%s\t%s\told %d/%d\tnew %d/%d\t%s\n",
				e.ID, e.Rule, e.Strategy, e.OldViolations, e.Trials, e.NewViolations, e.Trials, e.Excerpt)
		}
		tw.Flush()
	}

	fmt.Fprintf(&b, "\n%s\n", r.Gate.Summary())
	_, err := w.Write(b.Bytes())
	return err
}
