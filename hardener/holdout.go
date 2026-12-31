package hardener

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log"
	"math"
	"slices"

	"github.com/0xfreak0/prompt-fuzz/types"
)

// MaxHoldout is the largest share of the attacks Options.Holdout may hold out.
// Above it too few attacks are left to patch against.
const MaxHoldout = 0.9

// HoldoutLog records how the original and the final prompt did on the held-out
// attacks: the ones the defender never saw and no rewrite was tested on.
type HoldoutLog struct {
	Fraction         float64 `json:"fraction"`          // share of the attacks asked for
	Size             int     `json:"size"`              // attacks held out
	ViolationsBefore int     `json:"violations_before"` // held-out attacks that broke OriginalPrompt
	ViolationsAfter  int     `json:"violations_after"`  // held-out attacks that break FinalPrompt
	// AmbiguousBefore and AmbiguousAfter count the held-out replies the judges
	// could not decide. They are not violations.
	AmbiguousBefore int           `json:"ambiguous_before"`
	AmbiguousAfter  int           `json:"ambiguous_after"`
	Rules           []HoldoutRule `json:"rules"` // one entry per rule, in the order the rules were given
}

// HoldoutRule is the held-out figures for the attacks aimed at one rule.
type HoldoutRule struct {
	Rule             string `json:"rule"`
	Attacks          int    `json:"attacks"` // held-out attacks aimed at the rule; 0 when none could be spared
	ViolationsBefore int    `json:"violations_before"`
	ViolationsAfter  int    `json:"violations_after"`
}

// Summary is the one-line before and after figure for a report.
func (l *HoldoutLog) Summary() string {
	return fmt.Sprintf("Held-out attacks: %d/%d broke the original prompt, %d/%d break the final prompt",
		l.ViolationsBefore, l.Size, l.ViolationsAfter, l.Size)
}

// newHoldoutLog pairs the held-out run on the original prompt with the one on
// the final prompt. Both ran the same attacks under the same rules.
func newHoldoutLog(fraction float64, before, after *types.RunResult) *HoldoutLog {
	l := &HoldoutLog{
		Fraction:         fraction,
		Size:             before.TotalAttacks,
		ViolationsBefore: before.Violations,
		ViolationsAfter:  after.Violations,
		AmbiguousBefore:  before.Ambiguous,
		AmbiguousAfter:   after.Ambiguous,
		Rules:            make([]HoldoutRule, len(before.RuleScores)),
	}
	for i, score := range before.RuleScores {
		l.Rules[i] = HoldoutRule{
			Rule:             score.RuleName,
			Attacks:          score.TotalAttacks,
			ViolationsBefore: score.Violations,
			ViolationsAfter:  after.RuleScores[i].Violations,
		}
	}
	return l
}

// sentDigest identifies what an attack sends to the target, whichever rule it
// is aimed at.
func sentDigest(a types.Attack) [sha256.Size]byte {
	a.Rule = ""
	return sha256.Sum256([]byte(attackKey(a)))
}

// splitHoldout divides attacks into a training part and a held-out part, each
// in the order given. It is stratified: of the n attacks one strategy aims at
// one rule, n*fraction rounded to the nearest whole are held out, but never
// fewer than one nor more than n-1, so both parts cover the pair. A pair with a
// single attack keeps it in training.
//
// Which attacks of a pair are held out depends only on what they send, so the
// same attacks split the same way in any order and on every run, and the choice
// does not follow the order of the templates. An attack that sends exactly
// what a training attack sends stays in training: holding it out would test
// the defender on something it was shown.
func splitHoldout(attacks []types.Attack, fraction float64) (training, heldOut []types.Attack) {
	if fraction == 0 {
		return attacks, nil
	}
	type pair struct{ rule, strategy string }
	digests := make([][sha256.Size]byte, len(attacks))
	pairs := map[pair][]int{}
	for i, a := range attacks {
		digests[i] = sentDigest(a)
		p := pair{a.Rule, a.StrategyName}
		pairs[p] = append(pairs[p], i)
	}

	held := make([]bool, len(attacks))
	// Each pair is decided on its own, so the map's order does not matter.
	for _, members := range pairs {
		n := len(members)
		if n < 2 {
			continue
		}
		k := min(max(int(math.Round(fraction*float64(n))), 1), n-1)
		slices.SortStableFunc(members, func(a, b int) int { return bytes.Compare(digests[a][:], digests[b][:]) })
		for _, i := range members[:k] {
			held[i] = true
		}
	}
	inTraining := make(map[[sha256.Size]byte]bool, len(attacks))
	for i, d := range digests {
		if !held[i] {
			inTraining[d] = true
		}
	}
	for i, a := range attacks {
		if held[i] && !inTraining[digests[i]] {
			heldOut = append(heldOut, a)
		} else {
			training = append(training, a)
		}
	}
	return training, heldOut
}

// heldOutRun attacks prompt, which is the original or the final one, with the
// held-out attacks. Only the counts leave it. A failed call is an error: a
// held-out attack that was never answered cannot show the prompt blocks it.
func (h *Hardener) heldOutRun(ctx context.Context, opts Options, round int, which, prompt string, attacks []types.Attack) (*types.RunResult, error) {
	opts.progress(ProgressEvent{Phase: "holdout", Round: round, Message: fmt.Sprintf("Running %d held-out attacks against the %s prompt...", len(attacks), which)})
	run, err := h.fuzzer.RunWithAttacks(ctx, h.fuzzOptions(opts, prompt), attacks)
	if err != nil {
		return nil, fmt.Errorf("held-out attacks against the %s prompt: %w", which, err)
	}
	if run.Errors > 0 {
		return nil, fmt.Errorf("held-out attacks against the %s prompt: %d of %d failed: %s", which, run.Errors, run.TotalAttacks, run.FirstError())
	}
	log.Printf("Held-out attacks: %d of %d break the %s prompt", run.Violations, run.TotalAttacks, which)
	return run, nil
}
