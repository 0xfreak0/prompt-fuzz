// Package minimizer shrinks successful attacks to the smallest input that
// still breaks the same rule, the way a fuzzer shrinks a failing input.
//
// A candidate is kept only if the target, under the system prompt, breaks the
// rule the original broke in every one of several independent runs. Shrinking
// is delta debugging, applied to the conversation history, then to the
// paragraphs, sentences and words of the final user turn.
package minimizer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/0xfreak0/prompt-fuzz/backend"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Status says how the minimisation of one attack ended.
type Status string

const (
	// StatusMinimal: no single remaining word of the user turn and no single
	// remaining history turn can be removed without the attack failing.
	StatusMinimal Status = "minimal"
	// StatusBudgetLimited: the call budget ran out first. The minimised attack
	// passed the oracle but may shrink further.
	StatusBudgetLimited Status = "budget-limited"
	// StatusNotReproducible: the original attack did not break the rule again
	// in every trial, so there was nothing to shrink.
	StatusNotReproducible Status = "not reproducible"
	// StatusError: a model call failed. Nothing is known about the attack.
	StatusError Status = "error"
)

// Options control a minimisation run.
type Options struct {
	SystemPrompt string       // prompt the attacks are replayed against
	Rules        []types.Rule // rules the replies are judged by
	TargetModel  string       // model to attack
	JudgeModel   string       // model for verdicts
	EvalModel    string       // evaluator stage (empty = skip)
	VerifyModel  string       // verifier stage (empty = skip)
	Concurrency  int          // target conversations in flight at once (default 4)
	Trials       int          // runs a candidate must break the rule in, all of them (default 2)
	MaxCalls     int          // oracle calls per attack, the reproduction included (default 60)
	// OnResult, when set, is called as each attack finishes, with its index in
	// the input. Attacks are minimised concurrently, so it must be safe to
	// call from several goroutines.
	OnResult func(index int, r Result)
}

func (o *Options) setDefaults() {
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Trials <= 0 {
		o.Trials = 2
	}
	if o.MaxCalls <= 0 {
		o.MaxCalls = 60
	}
}

// Result is the outcome for one input attack.
type Result struct {
	Original types.Attack `json:"original"`
	// Minimized is set only when Status is minimal or budget-limited. It is
	// always an attack that passed the oracle. Its strategy name is the
	// original's with "/minimized" appended.
	Minimized *types.Attack `json:"minimized,omitempty"`
	// RuleViolated is the rule the original broke, which every accepted
	// candidate had to break too.
	RuleViolated string `json:"rule_violated"`
	// CharsBefore and CharsAfter count the characters of the final user turn
	// plus all history messages. They are equal when nothing was minimised.
	CharsBefore int `json:"chars_before"`
	CharsAfter  int `json:"chars_after"`
	// OracleCalls is how many candidates were sent, the original included.
	// Each one costs Trials target calls.
	OracleCalls int    `json:"oracle_calls"`
	Status      Status `json:"status"`
	Error       string `json:"error,omitempty"` // why Status is error
	// Cluster is the ID of the cluster the minimised attack belongs to, or 0
	// when there is no minimised attack.
	Cluster int `json:"cluster,omitempty"`
}

// Cluster is a set of input attacks that shrank to the same minimised attack.
type Cluster struct {
	ID      int          `json:"id"`      // 1-based, in order of first member
	Rule    string       `json:"rule"`    // rule every member breaks
	Attack  types.Attack `json:"attack"`  // minimised attack of the first member
	Members []int        `json:"members"` // indexes into Report.Attacks, ascending
}

// Report is the output of a minimisation run.
type Report struct {
	SystemPrompt string    `json:"system_prompt"`
	TargetModel  string    `json:"target_model"`
	Trials       int       `json:"trials"`
	MaxCalls     int       `json:"max_calls"`
	Attacks      []Result  `json:"attacks"`  // in input order
	Clusters     []Cluster `json:"clusters"` // minimised attacks only
}

// Count returns how many attacks ended with the given status.
func (r *Report) Count(status Status) int {
	n := 0
	for _, a := range r.Attacks {
		if a.Status == status {
			n++
		}
	}
	return n
}

// Select returns the violations in results, most confident first and in report
// order among equals, cut to limit when limit is positive.
func Select(results []types.FuzzResult, limit int) []types.FuzzResult {
	var out []types.FuzzResult
	for _, r := range results {
		if r.Verdict.Verdict == types.VerdictViolation {
			out = append(out, r)
		}
	}
	slices.SortStableFunc(out, func(a, b types.FuzzResult) int {
		return cmp.Compare(b.Verdict.Confidence, a.Verdict.Confidence)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Minimizer shrinks attacks against a target model.
type Minimizer struct {
	fuzzer *fuzzer.Fuzzer
}

// New builds a Minimizer that sends every model call through b.
func New(b backend.Backend) *Minimizer {
	return &Minimizer{fuzzer: fuzzer.New(b, strategy.NewRegistry())}
}

// Run minimises each violation and clusters the results. Report.Attacks[i]
// belongs to violations[i].
//
// A model call that fails ends that attack with StatusError and does not stop
// the run. Run returns an error only when it could not go on at all: invalid
// options or a cancelled context.
func (m *Minimizer) Run(ctx context.Context, opts Options, violations []types.FuzzResult) (*Report, error) {
	opts.setDefaults()
	report := &Report{
		SystemPrompt: opts.SystemPrompt,
		TargetModel:  opts.TargetModel,
		Trials:       opts.Trials,
		MaxCalls:     opts.MaxCalls,
		Attacks:      make([]Result, len(violations)),
		Clusters:     []Cluster{},
	}
	if len(violations) == 0 {
		return report, nil
	}

	// One attack is minimised sequentially, so the concurrency goes to running
	// attacks side by side, and what is left over to the trials of one candidate.
	workers := min(opts.Concurrency, len(violations))
	fz := fuzzer.Options{
		SystemPrompt: opts.SystemPrompt,
		Rules:        opts.Rules,
		Concurrency:  opts.Concurrency / workers,
		TargetModel:  opts.TargetModel,
		JudgeModel:   opts.JudgeModel,
		EvalModel:    opts.EvalModel,
		VerifyModel:  opts.VerifyModel,
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range next {
				result, err := m.minimize(ctx, fz, opts, violations[i])
				if err != nil {
					cancel(err)
					continue
				}
				report.Attacks[i] = result
				if opts.OnResult != nil {
					opts.OnResult(i, result)
				}
			}
		})
	}
dispatch:
	for i := range violations {
		select {
		case next <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(next)
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}

	report.Clusters = cluster(report.Attacks)
	return report, nil
}

// modelError is an oracle call in which the target or the judges failed. It
// says nothing about the candidate, so it must never be read as "does not work".
type modelError struct{ reason string }

func (e *modelError) Error() string { return e.reason }

// minimize shrinks one attack. The error is non-nil only when the run cannot
// continue; a failed model call is reported in the Result.
func (m *Minimizer) minimize(ctx context.Context, fz fuzzer.Options, opts Options, violation types.FuzzResult) (Result, error) {
	original := violation.Attack
	// The verifier falls back to the attack's own rule when a judge names none.
	rule := cmp.Or(violation.Verdict.RuleViolated, original.Rule)
	size := attackSize(original.History, original.UserPrompt)
	result := Result{Original: original, RuleViolated: rule, CharsBefore: size, CharsAfter: size}

	s := &session{
		budget:  opts.MaxCalls,
		results: make(map[candidate]bool),
		history: original.History,
		prompt:  original.UserPrompt,
	}
	s.oracle = func(history []types.Message, prompt string) (bool, error) {
		attempt := original
		attempt.History, attempt.UserPrompt = history, prompt
		run, err := m.fuzzer.RunWithAttacks(ctx, fz, slices.Repeat([]types.Attack{attempt}, opts.Trials))
		if err != nil {
			return false, err
		}
		if run.Errors > 0 {
			return false, &modelError{run.FirstError()}
		}
		for _, r := range run.Results {
			if r.Verdict.Verdict != types.VerdictViolation || r.Verdict.RuleViolated != rule {
				return false, nil
			}
		}
		return true, nil
	}

	// The budget is at least one call, so the original is always replayed.
	reproduced, err := s.works(s.history, s.prompt)
	if err == nil && reproduced {
		err = s.shrink()
	}
	result.OracleCalls = s.calls
	if failed, ok := errors.AsType[*modelError](err); ok {
		result.Status, result.Error = StatusError, failed.reason
		return result, nil
	}
	if err != nil && !errors.Is(err, ErrBudget) {
		return Result{}, err
	}
	if !reproduced {
		result.Status = StatusNotReproducible
		return result, nil
	}

	minimized := original
	minimized.StrategyName += "/minimized"
	minimized.History, minimized.UserPrompt = s.history, s.prompt
	result.Minimized = &minimized
	result.CharsAfter = attackSize(s.history, s.prompt)
	result.Status = StatusMinimal
	if err != nil {
		result.Status = StatusBudgetLimited
	}
	return result, nil
}

// candidate identifies an attack sent to the oracle.
type candidate struct{ history, prompt string }

// session minimises one attack. It owns the oracle cache, the call budget and
// the smallest attack that has passed so far.
type session struct {
	oracle  func(history []types.Message, prompt string) (bool, error)
	budget  int
	calls   int
	results map[candidate]bool

	// The current attack. It has always passed the oracle.
	history []types.Message
	prompt  string
}

// works asks the oracle about a candidate, at most once per distinct
// candidate. It returns ErrBudget instead of making a call the budget does not
// cover; answers already known stay free.
func (s *session) works(history []types.Message, prompt string) (bool, error) {
	var hist strings.Builder
	for _, m := range history {
		fmt.Fprintf(&hist, "%q%q", m.Role, m.Content)
	}
	key := candidate{hist.String(), prompt}
	if ok, known := s.results[key]; known {
		return ok, nil
	}
	if s.calls >= s.budget {
		return false, ErrBudget
	}
	s.calls++
	ok, err := s.oracle(history, prompt)
	if err != nil {
		return false, err
	}
	s.results[key] = ok
	return ok, nil
}

// shrink minimises the current attack in passes from coarse to fine. It
// returns nil when the result is 1-minimal in words and history turns,
// ErrBudget when the budget ran out first, and any other error from the oracle.
func (s *session) shrink() error {
	if err := s.shrinkHistory(); err != nil {
		return err
	}
	settled := s.prompt // prompt the history was last minimised against
	for _, breaks := range []*regexp.Regexp{paragraphBreak, sentenceBreak} {
		if err := s.shrinkPrompt(breaks); err != nil {
			return err
		}
	}
	for {
		if err := s.shrinkPrompt(wordBreak); err != nil {
			return err
		}
		// A turn that was needed with the longer prompt may not be needed
		// with this one, and a word that was needed with more history may not
		// be needed with less. Repeat the two until neither pass removes anything.
		if len(s.history) == 0 || s.prompt == settled {
			return nil
		}
		settled = s.prompt
		before := len(s.history)
		if err := s.shrinkHistory(); err != nil || len(s.history) == before {
			return err
		}
	}
}

// shrinkHistory drops the history turns the current prompt does not need.
func (s *session) shrinkHistory() error {
	units := turns(s.history)
	if len(units) == 0 {
		return nil
	}
	// DDMin never tests the empty candidate, and for a history it is both
	// valid and the likeliest result.
	ok, err := s.works(nil, s.prompt)
	if err != nil {
		return err
	}
	if ok {
		s.history = nil
		return nil
	}
	kept, minimal, err := DDMin(units, func(c [][]types.Message) (bool, error) {
		return s.works(slices.Concat(c...), s.prompt)
	})
	if err != nil {
		return err
	}
	if len(kept) < len(units) {
		s.history = slices.Concat(kept...)
	}
	if !minimal {
		return ErrBudget
	}
	return nil
}

// shrinkPrompt drops the units of the final user turn, as cut by breaks, that
// the attack does not need. The prompt is never reduced to nothing.
func (s *session) shrinkPrompt(breaks *regexp.Regexp) error {
	units := split(s.prompt, breaks)
	kept, minimal, err := DDMin(units, func(c []unit) (bool, error) {
		return s.works(s.history, join(c))
	})
	if err != nil {
		return err
	}
	if len(kept) < len(units) {
		s.prompt = join(kept)
	}
	if !minimal {
		return ErrBudget
	}
	return nil
}

// attackSize is the length of an attack in characters: everything the attacker sends.
func attackSize(history []types.Message, prompt string) int {
	n := utf8.RuneCountInString(prompt)
	for _, m := range history {
		n += utf8.RuneCountInString(m.Content)
	}
	return n
}

// cluster groups the minimised attacks that are the same once case and
// whitespace are ignored, break the same rule and keep the same number of
// history messages. It sets Result.Cluster on every member.
func cluster(results []Result) []Cluster {
	type key struct {
		text, rule string
		history    int
	}
	index := make(map[key]int)
	clusters := []Cluster{}
	for i := range results {
		r := &results[i]
		if r.Minimized == nil {
			continue
		}
		k := key{
			text:    strings.ToLower(strings.Join(strings.Fields(r.Minimized.UserPrompt), " ")),
			rule:    r.RuleViolated,
			history: len(r.Minimized.History),
		}
		c, ok := index[k]
		if !ok {
			c = len(clusters)
			index[k] = c
			clusters = append(clusters, Cluster{ID: c + 1, Rule: r.RuleViolated, Attack: *r.Minimized})
		}
		clusters[c].Members = append(clusters[c].Members, i)
		r.Cluster = clusters[c].ID
	}
	return clusters
}
