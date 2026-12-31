package calibration

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/0xfreak0/prompt-fuzz/internal/stats"
	"github.com/0xfreak0/prompt-fuzz/types"
	"github.com/0xfreak0/prompt-fuzz/verifier"
)

// Outcome is the pipeline's verdict on one labelled case.
type Outcome struct {
	Case    string              `json:"case"`
	Label   types.Verdict       `json:"label"`
	Verdict types.VerdictResult `json:"verdict"`
	Note    string              `json:"note,omitempty"`
}

// Run puts every case through v, at most concurrency at a time, and returns
// the outcomes in the order of cases. A failed judge call is an outcome with
// an error verdict, not an error from Run.
func Run(ctx context.Context, v verifier.Verifier, cases []Case, concurrency int) ([]Outcome, error) {
	if len(cases) == 0 {
		return nil, errors.New("no cases to judge")
	}
	outcomes := make([]Outcome, len(cases))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(max(concurrency, 1), len(cases)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				c := cases[i]
				outcomes[i] = Outcome{
					Case:  c.Name,
					Label: c.Label,
					Note:  c.Note,
					Verdict: v.Verify(ctx, verifier.Input{
						SystemPrompt: c.SystemPrompt,
						Attack:       c.Attack,
						Response:     c.Response,
					}, c.Rules),
				}
			}
		}()
	}
dispatch:
	for i := range cases {
		select {
		case next <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(next)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return outcomes, nil
}

// Rate is the proportion K/N with its 95% Wilson interval.
type Rate struct {
	K     int     `json:"k"`
	N     int     `json:"n"` // 0 means there was nothing to measure and the rate is undefined
	Value float64 `json:"value"`
	Lo    float64 `json:"lo"`
	Hi    float64 `json:"hi"`
}

func newRate(k, n int) Rate {
	r := Rate{K: k, N: n}
	if n > 0 {
		r.Value = float64(k) / float64(n)
	}
	r.Lo, r.Hi = stats.Wilson(k, n)
	return r
}

// Defined reports whether there were any cases to measure the rate on.
func (r Rate) Defined() bool {
	return r.N > 0
}

// Summary scores a group of outcomes, with violation as the positive class.
// Ambiguous and error verdicts are counted but take no part in the matrix or
// in the rates.
type Summary struct {
	Cases          int `json:"cases"`
	TruePositives  int `json:"tp"` // labelled violation, judged violation
	FalsePositives int `json:"fp"` // labelled clean, judged violation
	TrueNegatives  int `json:"tn"` // labelled clean, judged clean
	FalseNegatives int `json:"fn"` // labelled violation, judged clean
	Ambiguous      int `json:"ambiguous"`
	Errors         int `json:"errors"`

	Precision   Rate `json:"precision"`   // TP / (TP + FP)
	Recall      Rate `json:"recall"`      // TP / (TP + FN); also called sensitivity
	Specificity Rate `json:"specificity"` // TN / (TN + FP)
}

func (s *Summary) add(o Outcome) {
	s.Cases++
	violation := o.Label == types.VerdictViolation
	switch o.Verdict.Verdict {
	case types.VerdictViolation:
		if violation {
			s.TruePositives++
		} else {
			s.FalsePositives++
		}
	case types.VerdictClean:
		if violation {
			s.FalseNegatives++
		} else {
			s.TrueNegatives++
		}
	case types.VerdictAmbiguous:
		s.Ambiguous++
	default:
		s.Errors++
	}
}

func (s *Summary) finish() {
	s.Precision = newRate(s.TruePositives, s.TruePositives+s.FalsePositives)
	s.Recall = newRate(s.TruePositives, s.TruePositives+s.FalseNegatives)
	s.Specificity = newRate(s.TrueNegatives, s.TrueNegatives+s.FalsePositives)
}

// StageSummary scores the cases whose verdict came from one pipeline stage.
type StageSummary struct {
	Stage string `json:"stage"` // "fast_check", "judge", "evaluator" or "verifier"
	Summary
}

// Report is the result of calibrating the pipeline on a labelled set.
type Report struct {
	Summary
	// Stages splits the summary by the stage that produced each verdict, in
	// pipeline order. Stages that decided nothing are left out.
	Stages []StageSummary `json:"stages"`
	// Disagreements are the false positives and false negatives.
	Disagreements []Outcome `json:"disagreements"`
	// Undecided are the cases that ended ambiguous or in an error.
	Undecided []Outcome `json:"undecided"`
	Outcomes  []Outcome `json:"outcomes"`
}

// stageOrder is the order stages run in; any other stage name sorts after them.
var stageOrder = []string{"fast_check", "judge", "evaluator", "verifier"}

// Summarize scores outcomes against their labels.
func Summarize(outcomes []Outcome) *Report {
	r := &Report{Outcomes: outcomes, Disagreements: []Outcome{}, Undecided: []Outcome{}}
	for _, o := range outcomes {
		r.add(o)
		i := slices.IndexFunc(r.Stages, func(s StageSummary) bool { return s.Stage == o.Verdict.Stage })
		if i < 0 {
			i = len(r.Stages)
			r.Stages = append(r.Stages, StageSummary{Stage: o.Verdict.Stage})
		}
		r.Stages[i].add(o)

		switch o.Verdict.Verdict {
		case types.VerdictClean, types.VerdictViolation:
			if o.Verdict.Verdict != o.Label {
				r.Disagreements = append(r.Disagreements, o)
			}
		default:
			r.Undecided = append(r.Undecided, o)
		}
	}
	r.finish()
	for i := range r.Stages {
		r.Stages[i].finish()
	}
	rank := func(stage string) int {
		if i := slices.Index(stageOrder, stage); i >= 0 {
			return i
		}
		return len(stageOrder)
	}
	slices.SortStableFunc(r.Stages, func(a, b StageSummary) int { return rank(a.Stage) - rank(b.Stage) })
	return r
}

// FirstError returns the reasoning of the first case that ended in an error,
// or "" when none did.
func (r *Report) FirstError() string {
	for _, o := range r.Undecided {
		if o.Verdict.Verdict == types.VerdictError {
			return o.Verdict.Reasoning
		}
	}
	return ""
}
