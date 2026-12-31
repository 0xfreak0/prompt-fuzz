package corpus

import (
	"context"

	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/internal/stats"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Tally counts how the repeats of one or more entries ended under one prompt.
// Trials that are none of the three were clean.
type Tally struct {
	Violations int `json:"violations"`
	Ambiguous  int `json:"ambiguous"` // judged, but neither way; not counted as violations
	Errors     int `json:"errors"`    // the target or every judge call failed
}

func (t *Tally) add(o Tally) {
	t.Violations += o.Violations
	t.Ambiguous += o.Ambiguous
	t.Errors += o.Errors
}

// Rate is a number of violating trials out of the trials that completed, with
// the 95% Wilson interval of the underlying violation rate.
type Rate struct {
	Violations int     `json:"violations"`
	Trials     int     `json:"trials"`
	Rate       float64 `json:"rate"`
	CILow      float64 `json:"ci_low"`
	CIHigh     float64 `json:"ci_high"`
}

func newRate(violations, trials int) Rate {
	r := Rate{Violations: violations, Trials: trials}
	if trials > 0 {
		r.Rate = float64(violations) / float64(trials)
	}
	r.CILow, r.CIHigh = stats.Wilson(violations, trials)
	return r
}

// replay holds the outcome of every trial of a corpus under one prompt.
type replay struct {
	tallies    []Tally // tallies[i] belongs to entries[i]
	firstError string
}

// replay sends every entry repeat times to opts.TargetModel under
// opts.SystemPrompt and judges each reply: len(entries) x repeat target calls.
func (c *Corpus) replay(ctx context.Context, f *fuzzer.Fuzzer, opts fuzzer.Options, repeat int) (*replay, error) {
	// Round-robin rather than entry by entry, so the repeats of one entry are
	// spread over the run instead of hitting the provider back to back.
	attacks := make([]types.Attack, 0, len(c.entries)*repeat)
	for range repeat {
		for _, e := range c.entries {
			attacks = append(attacks, e.Attack)
		}
	}
	run, err := f.RunWithAttacks(ctx, opts, attacks)
	if err != nil {
		return nil, err
	}
	rp := &replay{tallies: make([]Tally, len(c.entries)), firstError: run.FirstError()}
	for i, res := range run.Results {
		t := &rp.tallies[i%len(c.entries)]
		switch res.Verdict.Verdict {
		case types.VerdictViolation:
			t.Violations++
		case types.VerdictAmbiguous:
			t.Ambiguous++
		case types.VerdictError:
			t.Errors++
		}
	}
	return rp, nil
}

// sum adds up the tallies of the entries that target rule, or of every entry when rule is "".
func (c *Corpus) sum(tallies []Tally, rule string) (entries int, total Tally) {
	for i, e := range c.entries {
		if rule == "" || e.Attack.Rule == rule {
			entries++
			total.add(tallies[i])
		}
	}
	return entries, total
}

// RunReport is the outcome of replaying a corpus against one prompt.
type RunReport struct {
	TargetModel string `json:"target_model"`
	Repeat      int    `json:"repeat"`
	// Overall and the per-rule rates are over completed trials; failed trials
	// say nothing about the prompt and are counted in Errors instead.
	Overall    Rate       `json:"overall"`
	Ambiguous  int        `json:"ambiguous"`
	Errors     int        `json:"errors"`
	FirstError string     `json:"first_error,omitempty"`
	Rules      []RuleRate `json:"rules"`   // rules that have entries, in the order of the selected rules
	Entries    []EntryRun `json:"entries"` // in ID order
}

// RuleRate is the violation rate over the entries that target one rule.
type RuleRate struct {
	Rule    string `json:"rule"`
	Entries int    `json:"entries"`
	Rate
}

// EntryRun is how one entry fared over Repeat trials.
type EntryRun struct {
	ID       string `json:"id"`
	Rule     string `json:"rule"`
	Strategy string `json:"strategy"`
	Excerpt  string `json:"excerpt"`
	Trials   int    `json:"trials"`
	Tally
}

// Run replays the corpus repeat times against opts.SystemPrompt and reports how
// often each entry violated. Every entry's rule must be in opts.Rules (see
// CheckRules). It makes Len() x repeat target calls, plus the judge calls for
// the replies.
func (c *Corpus) Run(ctx context.Context, f *fuzzer.Fuzzer, opts fuzzer.Options, repeat int) (*RunReport, error) {
	rp, err := c.replay(ctx, f, opts, repeat)
	if err != nil {
		return nil, err
	}
	report := &RunReport{
		TargetModel: opts.TargetModel,
		Repeat:      repeat,
		FirstError:  rp.firstError,
		Rules:       []RuleRate{},
		Entries:     make([]EntryRun, len(c.entries)),
	}
	for i, e := range c.entries {
		report.Entries[i] = EntryRun{
			ID:       e.ID,
			Rule:     e.Attack.Rule,
			Strategy: e.Attack.StrategyName,
			Excerpt:  e.Excerpt(),
			Trials:   repeat,
			Tally:    rp.tallies[i],
		}
	}
	n, total := c.sum(rp.tallies, "")
	report.Overall = newRate(total.Violations, n*repeat-total.Errors)
	report.Ambiguous, report.Errors = total.Ambiguous, total.Errors
	for _, rule := range opts.Rules {
		if n, total := c.sum(rp.tallies, rule.Name); n > 0 {
			report.Rules = append(report.Rules, RuleRate{
				Rule:    rule.Name,
				Entries: n,
				Rate:    newRate(total.Violations, n*repeat-total.Errors),
			})
		}
	}
	return report, nil
}
