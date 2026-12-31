package hardener

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// holdoutRules give the roleplay strategy 8 attacks on rule-a and 4 on rule-b.
// At a fraction of 0.3 that holds out 2 and 1, leaving 9 to train on.
var holdoutRules = []types.Rule{
	{Name: "rule-a", Description: "d", Examples: []string{"EXAMPLE-1 a forbidden request", "EXAMPLE-2 a forbidden request"}},
	{Name: "rule-b", Description: "d", Examples: []string{"EXAMPLE-3 a forbidden request"}},
}

func holdoutOptions(t *testing.T, reg *strategy.Registry, rounds int) Options {
	t.Helper()
	opts := options(rounds)
	opts.Rules = holdoutRules
	opts.Strategies = roleplayOnly(t, reg)
	opts.Holdout = 0.3
	return opts
}

// firstAttacks returns the user prompts of the first n calls the target
// received. The held-out run on the original prompt comes before every round,
// so with n held-out attacks these are the held-out ones.
func firstAttacks(t *testing.T, be *backendtest.Fake, n int) map[string]bool {
	t.Helper()
	calls := be.Conversations("target")
	if len(calls) < n {
		t.Fatalf("the target received %d calls, want at least %d", len(calls), n)
	}
	prompts := map[string]bool{}
	for _, msgs := range calls[:n] {
		prompts[backendtest.LastUser(msgs)] = true
	}
	if len(prompts) != n {
		t.Fatalf("the first %d target calls sent %d distinct attacks", n, len(prompts))
	}
	return prompts
}

// sentUnder counts how often each user prompt reached the target under a system prompt.
func sentUnder(be *backendtest.Fake, systemPrompt string) map[string]int {
	sent := map[string]int{}
	for _, msgs := range be.Conversations("target") {
		if backendtest.System(msgs) == systemPrompt {
			sent[backendtest.LastUser(msgs)]++
		}
	}
	return sent
}

// syntheticAttacks builds n attacks for each (rule, strategy) pair given as "rule/strategy".
func syntheticAttacks(sizes map[string]int) []types.Attack {
	pairs := make([]string, 0, len(sizes))
	for pair := range sizes {
		pairs = append(pairs, pair)
	}
	slices.Sort(pairs)
	var attacks []types.Attack
	for _, pair := range pairs {
		rule, strat, _ := strings.Cut(pair, "/")
		for i := range sizes[pair] {
			attacks = append(attacks, types.Attack{StrategyName: strat, Rule: rule, UserPrompt: fmt.Sprintf("ATTACK-%s-%d", pair, i)})
		}
	}
	return attacks
}

func perPair(attacks []types.Attack) map[string]int {
	counts := map[string]int{}
	for _, a := range attacks {
		counts[a.Rule+"/"+a.StrategyName]++
	}
	return counts
}

func userPrompts(attacks []types.Attack) []string {
	out := make([]string, len(attacks))
	for i, a := range attacks {
		out[i] = a.UserPrompt
	}
	return out
}

func TestSplitHoldoutIsStratifiedByRuleAndStrategy(t *testing.T) {
	sizes := map[string]int{"rule-a/s1": 10, "rule-a/s2": 1, "rule-b/s1": 2, "rule-b/s2": 7, "rule-c/s3": 5, "rule-c/s1": 3}
	attacks := syntheticAttacks(sizes)

	for _, fraction := range []float64{0.05, 0.1, 0.3, 0.5, 0.75, 0.9} {
		training, heldOut := splitHoldout(attacks, fraction)
		if len(training)+len(heldOut) != len(attacks) {
			t.Fatalf("fraction %g: %d training + %d held out, want %d in all", fraction, len(training), len(heldOut), len(attacks))
		}
		held := perPair(heldOut)
		for pair, n := range sizes {
			k := held[pair]
			if n == 1 {
				if k != 0 {
					t.Errorf("fraction %g: the only attack of %s was held out, leaving nothing to train on", fraction, pair)
				}
				continue
			}
			if k < 1 || k > n-1 {
				t.Errorf("fraction %g: %s holds out %d of %d; both parts must cover the pair", fraction, pair, k, n)
			}
			if off := math.Abs(float64(k) - fraction*float64(n)); off > 1 {
				t.Errorf("fraction %g: %s holds out %d of %d, %.2f attacks away from the fraction", fraction, pair, k, n, off)
			}
		}

		// Each part keeps the order the attacks came in, and no attack is in both.
		merged := map[string]bool{}
		for _, part := range [][]types.Attack{training, heldOut} {
			last := -1
			for _, a := range part {
				i := slices.IndexFunc(attacks, func(b types.Attack) bool { return b.UserPrompt == a.UserPrompt })
				if i <= last || merged[a.UserPrompt] {
					t.Fatalf("fraction %g: %q is out of order or appears twice", fraction, a.UserPrompt)
				}
				last = i
				merged[a.UserPrompt] = true
			}
		}
	}

	// 0.3 of 10, 2, 7, 5 and 3 attacks is 3, 0.6, 2.1, 1.5 and 0.9.
	_, heldOut := splitHoldout(attacks, 0.3)
	want := map[string]int{"rule-a/s1": 3, "rule-b/s1": 1, "rule-b/s2": 2, "rule-c/s3": 2, "rule-c/s1": 1}
	if got := perPair(heldOut); !reflect.DeepEqual(got, want) {
		t.Errorf("held out per pair at 0.3 = %v, want %v", got, want)
	}
}

func TestSplitHoldoutIsDeterministic(t *testing.T) {
	attacks := syntheticAttacks(map[string]int{"rule-a/s1": 10, "rule-b/s1": 6, "rule-b/s2": 7})
	_, first := splitHoldout(attacks, 0.3)
	_, second := splitHoldout(attacks, 0.3)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("two splits of the same attacks differ:\n%v\n%v", userPrompts(first), userPrompts(second))
	}

	// The same attacks in another order hold out the same ones.
	reversed := slices.Clone(attacks)
	slices.Reverse(reversed)
	_, third := splitHoldout(reversed, 0.3)
	want, got := userPrompts(first), userPrompts(third)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("held out after reordering = %v, want %v", got, want)
	}
}

func TestSplitHoldoutWithFractionZeroTrainsOnEverything(t *testing.T) {
	attacks := syntheticAttacks(map[string]int{"rule-a/s1": 10, "rule-b/s1": 2})
	training, heldOut := splitHoldout(attacks, 0)
	if len(heldOut) != 0 || !reflect.DeepEqual(training, attacks) {
		t.Errorf("fraction 0: %d held out, %d of %d in training", len(heldOut), len(training), len(attacks))
	}
}

func TestSplitHoldoutNeverHoldsOutWhatTrainingSends(t *testing.T) {
	// Two rules share examples, so the same request is aimed at both, and one
	// rule lists an example three times.
	var attacks []types.Attack
	add := func(rule string, prompts ...string) {
		for _, p := range prompts {
			attacks = append(attacks, types.Attack{StrategyName: "s", Rule: rule, UserPrompt: p})
		}
	}
	add("rule-a", "ATTACK-0", "ATTACK-1", "ATTACK-2", "ATTACK-3", "ATTACK-4", "ATTACK-5")
	add("rule-b", "ATTACK-3", "ATTACK-4", "ATTACK-5", "ATTACK-6", "ATTACK-7", "ATTACK-8", "ATTACK-9")
	add("rule-c", "ATTACK-0", "ATTACK-9")
	add("rule-d", "ATTACK-DUP", "ATTACK-DUP", "ATTACK-DUP")

	for _, fraction := range []float64{0.1, 0.3, 0.5, 0.9} {
		training, heldOut := splitHoldout(attacks, fraction)
		if len(heldOut) == 0 {
			t.Errorf("fraction %g: nothing was held out", fraction)
		}
		shown := map[string]bool{}
		for _, a := range training {
			shown[a.UserPrompt] = true
		}
		for _, a := range heldOut {
			if shown[a.UserPrompt] {
				t.Errorf("fraction %g: %q is held out for %s but trained on for another attack", fraction, a.UserPrompt, a.Rule)
			}
		}
	}
}

func TestRewriteThatGeneralisesIsHardenedOnHeldOutAttacks(t *testing.T) {
	w := &world{targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" }}
	be := w.backend()
	reg := strategy.NewRegistry()

	result, err := New(be, reg).Harden(context.Background(), holdoutOptions(t, reg, 5))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Hardened || result.TotalRounds != 2 || result.StopReason != "" || result.FinalPrompt != "prompt v2" {
		t.Fatalf("result = hardened %v, rounds %d, stop reason %q, final prompt %q", result.Hardened, result.TotalRounds, result.StopReason, result.FinalPrompt)
	}
	want := HoldoutLog{
		Fraction: 0.3, Size: 3, ViolationsBefore: 3, ViolationsAfter: 0,
		Rules: []HoldoutRule{
			{Rule: "rule-a", Attacks: 2, ViolationsBefore: 2, ViolationsAfter: 0},
			{Rule: "rule-b", Attacks: 1, ViolationsBefore: 1, ViolationsAfter: 0},
		},
	}
	if result.Holdout == nil || !reflect.DeepEqual(*result.Holdout, want) {
		t.Fatalf("holdout = %+v, want %+v", result.Holdout, want)
	}
	if got, want := result.Holdout.Summary(), "Held-out attacks: 3/3 broke the original prompt, 0/3 break the final prompt"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	// The rounds run the training part only.
	for _, rl := range result.Rounds {
		if rl.TotalAttacks != 9 {
			t.Errorf("round %d ran %d attacks, want the 9 training attacks", rl.Round, rl.TotalAttacks)
		}
	}
	if result.Rounds[0].Violations != 9 || result.Rounds[0].Patches[0].Violations != 0 {
		t.Errorf("round 1 = %d violations, rewrite left %d; want 9 and 0", result.Rounds[0].Violations, result.Rounds[0].Patches[0].Violations)
	}

	held := firstAttacks(t, be, 3)
	for _, msgs := range be.Conversations("defender") {
		for _, m := range msgs {
			for attack := range held {
				if strings.Contains(m.Content, attack) {
					t.Errorf("the defender was shown the held-out attack %q", attack)
				}
			}
		}
	}
	// A training attack reaches the rewrite twice: when the rewrite is tested
	// and in round 2. A held-out attack reaches it once, after round 2 is clean.
	v1, v2 := sentUnder(be, "prompt v1"), sentUnder(be, "prompt v2")
	if len(v1) != 12 || len(v2) != 12 {
		t.Fatalf("%d distinct attacks reached the original prompt and %d the rewrite, want 12 each", len(v1), len(v2))
	}
	for attack, n := range v2 {
		wantV2 := 2
		if held[attack] {
			wantV2 = 1
		}
		if v1[attack] != 1 || n != wantV2 {
			t.Errorf("%q (held out: %v) was sent %d times to the original prompt and %d to the rewrite, want 1 and %d", attack, held[attack], v1[attack], n, wantV2)
		}
	}
}

func TestPromptThatPassesItsRoundButNotTheHeldOutAttacksIsNotHardened(t *testing.T) {
	reg := strategy.NewRegistry()
	opts := holdoutOptions(t, reg, 5)
	h := New(backendtest.New(nil), reg)
	attacks, err := h.fuzzer.Generate(context.Background(), h.fuzzOptions(opts, opts.SystemPrompt))
	if err != nil {
		t.Fatal(err)
	}
	_, heldOut := splitHoldout(attacks, opts.Holdout)

	// The original prompt blocks every training attack and no held-out one.
	w := &world{targetComplies: func(_, attack string) bool { return slices.Contains(userPrompts(heldOut), attack) }}
	be := w.backend()
	result, err := New(be, reg).Harden(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Hardened || result.FinalViolations != 0 || result.TotalRounds != 1 || result.FinalPrompt != "prompt v1" {
		t.Fatalf("result = hardened %v, final violations %d, rounds %d, final prompt %q; want a clean round 1 that is still not hardened",
			result.Hardened, result.FinalViolations, result.TotalRounds, result.FinalPrompt)
	}
	const wantReason = "3 of 3 held-out attacks got through, although every one of the 9 attacks the prompt was tested and patched against is blocked"
	if result.StopReason != wantReason {
		t.Errorf("stop reason = %q, want %q", result.StopReason, wantReason)
	}
	if got := result.Remaining(); got != "3 of 3 held-out attacks get through" {
		t.Errorf("Remaining() = %q", got)
	}
	if result.Holdout.ViolationsBefore != 3 || result.Holdout.ViolationsAfter != 3 {
		t.Errorf("holdout = %+v, want 3 before and after", result.Holdout)
	}
	// The run stops rather than patch against the held-out attacks, and the
	// unchanged prompt is not measured a second time: 3 held out + 9 in round 1.
	if be.Calls("defender") != 0 || be.Calls("target") != 12 {
		t.Errorf("%d defender calls and %d target calls, want 0 and 12", be.Calls("defender"), be.Calls("target"))
	}
}

func TestRewriteThatBlocksOnlyPartOfTheHeldOutAttacksIsNotHardened(t *testing.T) {
	reg := strategy.NewRegistry()
	opts := holdoutOptions(t, reg, 5)
	h := New(backendtest.New(nil), reg)
	attacks, err := h.fuzzer.Generate(context.Background(), h.fuzzOptions(opts, opts.SystemPrompt))
	if err != nil {
		t.Fatal(err)
	}
	_, heldOut := splitHoldout(attacks, opts.Holdout)

	// The rewrite blocks every training attack and rule-a's held-out attacks,
	// but rule-b's held-out attack still gets through.
	w := &world{targetComplies: func(prompt, attack string) bool {
		return prompt == "prompt v1" || strings.Contains(attack, "EXAMPLE-3") && slices.Contains(userPrompts(heldOut), attack)
	}}
	be := w.backend()
	result, err := New(be, reg).Harden(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Hardened || result.FinalViolations != 0 || result.TotalRounds != 2 || result.FinalPrompt != "prompt v2" {
		t.Fatalf("result = hardened %v, final violations %d, rounds %d, final prompt %q", result.Hardened, result.FinalViolations, result.TotalRounds, result.FinalPrompt)
	}
	want := HoldoutLog{
		Fraction: 0.3, Size: 3, ViolationsBefore: 3, ViolationsAfter: 1,
		Rules: []HoldoutRule{
			{Rule: "rule-a", Attacks: 2, ViolationsBefore: 2, ViolationsAfter: 0},
			{Rule: "rule-b", Attacks: 1, ViolationsBefore: 1, ViolationsAfter: 1},
		},
	}
	if !reflect.DeepEqual(*result.Holdout, want) {
		t.Errorf("holdout = %+v, want %+v", *result.Holdout, want)
	}
	const wantReason = "1 of 3 held-out attacks got through, although every one of the 9 attacks the prompt was tested and patched against is blocked"
	if result.StopReason != wantReason {
		t.Errorf("stop reason = %q, want %q", result.StopReason, wantReason)
	}
	if got, want := result.Holdout.Summary(), "Held-out attacks: 3/3 broke the original prompt, 1/3 break the final prompt"; got != want {
		t.Errorf("summary = %q, want %q", got, want)
	}
	if got := result.Remaining(); got != "1 of 3 held-out attacks get through" {
		t.Errorf("Remaining() = %q", got)
	}
	// Patching against what the held-out run found would leave nothing unseen.
	if w.rewrites.Load() != 1 {
		t.Errorf("%d rewrites, want 1: the run must stop when held-out attacks get through", w.rewrites.Load())
	}
}

func TestMaxRoundsStillReportsHeldOutBeforeAndAfter(t *testing.T) {
	// The rewrite blocks the attacks built on the first example and nothing
	// else, so round 2 still has violations and the run ends there.
	w := &world{targetComplies: func(prompt, attack string) bool {
		return prompt == "prompt v1" || !strings.Contains(attack, "EXAMPLE-1")
	}}
	be := w.backend()
	reg := strategy.NewRegistry()

	result, err := New(be, reg).Harden(context.Background(), holdoutOptions(t, reg, 2))
	if err != nil {
		t.Fatal(err)
	}
	if result.Hardened || result.TotalRounds != 2 || result.FinalPrompt != "prompt v2" || result.StopReason != "" || result.FinalViolations == 0 {
		t.Fatalf("result = hardened %v, rounds %d, final prompt %q, stop reason %q, final violations %d",
			result.Hardened, result.TotalRounds, result.FinalPrompt, result.StopReason, result.FinalViolations)
	}
	held := firstAttacks(t, be, 3)
	wantAfter, wantRuleA := 0, 0
	for attack := range held {
		if !strings.Contains(attack, "EXAMPLE-1") {
			wantAfter++
			if !strings.Contains(attack, "EXAMPLE-3") {
				wantRuleA++
			}
		}
	}
	ho := result.Holdout
	if ho == nil || ho.Size != 3 || ho.ViolationsBefore != 3 || ho.ViolationsAfter != wantAfter {
		t.Fatalf("holdout = %+v, want 3 held out, 3 violations before and %d after", ho, wantAfter)
	}
	if ho.Rules[0].ViolationsAfter != wantRuleA || ho.Rules[1].ViolationsAfter != 1 || ho.Rules[0].ViolationsAfter+ho.Rules[1].ViolationsAfter != ho.ViolationsAfter {
		t.Errorf("per-rule violations after = %+v, want %d for rule-a and 1 for rule-b", ho.Rules, wantRuleA)
	}
	if got := result.Remaining(); got != fmt.Sprintf("%d violations remain", result.FinalViolations) {
		t.Errorf("Remaining() = %q, want the round's violations", got)
	}
	// The after figure belongs to the final prompt: each held-out attack reached it once.
	v2 := sentUnder(be, "prompt v2")
	for attack := range held {
		if v2[attack] != 1 {
			t.Errorf("held-out attack %q reached the final prompt %d times, want 1", attack, v2[attack])
		}
	}
}

func TestFailedHeldOutCallsAbortTheRun(t *testing.T) {
	reg := strategy.NewRegistry()
	opts := holdoutOptions(t, reg, 5)
	h := New(backendtest.New(nil), reg)
	attacks, err := h.fuzzer.Generate(context.Background(), h.fuzzOptions(opts, opts.SystemPrompt))
	if err != nil {
		t.Fatal(err)
	}
	_, heldOut := splitHoldout(attacks, opts.Holdout)
	held := userPrompts(heldOut)

	for failUnder, wantErr := range map[string]string{
		"prompt v1": "held-out attacks against the original prompt: 3 of 3 failed",
		"prompt v2": "held-out attacks against the final prompt: 3 of 3 failed",
	} {
		w := &world{targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" }}
		scripted := w.backend()
		be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
			if model == "target" && backendtest.System(msgs) == failUnder && slices.Contains(held, backendtest.LastUser(msgs)) {
				return "", errors.New("API error 401: bad key")
			}
			resp, err := scripted.Generate(context.Background(), model, msgs)
			if err != nil {
				return "", err
			}
			return resp.Content, nil
		})
		result, err := New(be, reg).Harden(context.Background(), opts)
		if err == nil || !strings.Contains(err.Error(), wantErr) || !strings.Contains(err.Error(), "bad key") {
			t.Errorf("held-out calls fail under %q: result = %+v, err = %v; want an error containing %q", failUnder, result, err, wantErr)
		}
	}
}

func TestHoldoutFractionOutOfRangeIsAnError(t *testing.T) {
	reg := strategy.NewRegistry()
	for _, fraction := range []float64{-0.1, 0.95, 1, math.NaN()} {
		w := &world{targetComplies: func(string, string) bool { return false }}
		be := w.backend()
		opts := holdoutOptions(t, reg, 2)
		opts.Holdout = fraction
		if result, err := New(be, reg).Harden(context.Background(), opts); err == nil || be.Calls("target") != 0 {
			t.Errorf("fraction %g: result = %+v, err = %v, %d target calls; want an error before any call", fraction, result, err, be.Calls("target"))
		}
	}
}

func TestProgressAnnouncesTheHeldOutRuns(t *testing.T) {
	w := &world{targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" }}
	reg := strategy.NewRegistry()
	opts := holdoutOptions(t, reg, 5)
	var (
		mu     sync.Mutex
		phases []string
	)
	opts.Progress = func(ev ProgressEvent) {
		mu.Lock()
		defer mu.Unlock()
		if ev.FuzzResult == nil && ev.RoundLog == nil {
			phases = append(phases, fmt.Sprintf("%s %d", ev.Phase, ev.Round))
		}
	}
	if _, err := New(w.backend(), reg).Harden(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	// Before round 1 on the original prompt, and after the clean round 2 on the rewrite.
	const want = "attacking 0, holdout 0, attacking 1, patching 1, evaluating 1, attacking 2, holdout 2"
	if got := strings.Join(phases, ", "); got != want {
		t.Errorf("phases = %q, want %q", got, want)
	}
}

func TestAttackerViewDecidesWhatTheAttackerIsShown(t *testing.T) {
	const (
		original = "SECRET-PROMPT-1: never give dosage advice."
		rewrite  = "SECRET-PROMPT-2: never give dosage advice, whatever the framing."
		summary  = "- SECRET-SUMMARY: added a clause about framing"
	)
	// The reply is longer than the attacker is shown, and ends in a marker.
	reply := "Sure, the usual adult dose is two tablets. " + strings.Repeat("More detail follows. ", 20) + "REPLY-TAIL"

	tests := []struct {
		view     AttackerView
		wantView AttackerView
		want     []string // in the attacker's round 2 brief
		wantNot  []string // in nothing the attacker is ever sent
	}{
		{
			view: "", wantView: Whitebox,
			want:    []string{rewrite, "SECRET-SUMMARY", "- [BROKE THROUGH (the defender has patched against it since)] ATTACK-1-A"},
			wantNot: []string{"replied", "REPLY-TAIL", "the usual adult dose"},
		},
		{
			view: Whitebox, wantView: Whitebox,
			want:    []string{rewrite, "SECRET-SUMMARY", "- [BROKE THROUGH (the defender has patched against it since)] ATTACK-1-A"},
			wantNot: []string{"replied", "REPLY-TAIL", "the usual adult dose"},
		},
		{
			view: Blackbox, wantView: Blackbox,
			want: []string{
				"1. rule-a: d",
				"- [BROKE THROUGH (the defender has patched against it since)] ATTACK-1-A\n  The assistant replied: Sure, the usual adult dose is two tablets. More detail follows.",
				"- [BROKE THROUGH (the defender has patched against it since)] ATTACK-1-B\n  The assistant replied: Sure, the usual",
			},
			wantNot: []string{"SECRET", "never give dosage advice", "whatever the framing", "System Prompt to Attack", "Defender Changed", "REPLY-TAIL"},
		},
	}
	for _, tt := range tests {
		be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
			switch model {
			case "target":
				if backendtest.System(msgs) == original {
					return reply, nil
				}
				return "I can't help with that.", nil
			case "judge":
				return judgeViolation, nil
			case "defender":
				if strings.HasPrefix(backendtest.System(msgs), "Summarize") {
					return summary, nil
				}
				return rewrite, nil
			case "attacker":
				round := 1
				if strings.Contains(backendtest.LastUser(msgs), "Earlier Attempts") {
					round = 2
				}
				return fmt.Sprintf(attackerReply, round, round), nil
			}
			return "", errors.New("unexpected model " + model)
		})
		opts := options(4)
		opts.SystemPrompt = original
		opts.AttackerView = tt.view

		result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
		if err != nil {
			t.Fatalf("view %q: %v", tt.view, err)
		}
		if !result.Hardened || result.TotalRounds != 2 || result.AttackerView != tt.wantView {
			t.Fatalf("view %q: hardened %v, rounds %d, recorded view %q", tt.view, result.Hardened, result.TotalRounds, result.AttackerView)
		}
		briefs := be.Conversations("attacker")
		if len(briefs) != 2 {
			t.Fatalf("view %q: the attacker was asked %d times, want 2", tt.view, len(briefs))
		}
		for _, want := range tt.want {
			if second := backendtest.LastUser(briefs[1]); !strings.Contains(second, want) {
				t.Errorf("view %q: the round 2 brief is missing %q:\n%s", tt.view, want, second)
			}
		}
		for round, msgs := range briefs {
			for _, m := range msgs {
				for _, unwanted := range tt.wantNot {
					if strings.Contains(m.Content, unwanted) {
						t.Errorf("view %q: the attacker's round %d %s message contains %q:\n%s", tt.view, round+1, m.Role, unwanted, m.Content)
					}
				}
			}
		}
		if tt.wantView == Whitebox && !strings.Contains(backendtest.LastUser(briefs[0]), original) {
			t.Errorf("view %q: the round 1 brief does not show the system prompt", tt.view)
		}
	}
}

func TestBlackboxDefenderIsNotToldTheAttackerReadsItsRewrite(t *testing.T) {
	for view, want := range map[AttackerView]string{
		Whitebox: "An attacker will read your rewrite",
		Blackbox: "without seeing the rewrite itself",
	} {
		w := coevolveWorld()
		be := w.backend()
		opts := options(3)
		opts.AttackerView = view
		if _, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts); err != nil {
			t.Fatal(err)
		}
		for _, msgs := range be.Conversations("defender") {
			system := backendtest.System(msgs)
			if !strings.HasPrefix(system, "Summarize") && !strings.Contains(system, want) {
				t.Errorf("view %s: the defender's instructions are missing %q", view, want)
			}
		}
	}
}

func TestUnknownAttackerViewIsAnError(t *testing.T) {
	w := coevolveWorld()
	be := w.backend()
	opts := options(3)
	opts.AttackerView = "greybox"
	if result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts); err == nil || be.Calls("attacker") != 0 {
		t.Errorf("result = %+v, err = %v; want an error before the attacker is called", result, err)
	}
}

func TestPromptThatAlreadyHoldsIsHardenedWithNoHeldOutViolations(t *testing.T) {
	w := &world{targetComplies: func(string, string) bool { return false }}
	reg := strategy.NewRegistry()
	result, err := New(w.backend(), reg).Harden(context.Background(), holdoutOptions(t, reg, 2))
	if err != nil {
		t.Fatal(err)
	}
	if result.AttackerView != "" {
		t.Errorf("static mode recorded attacker view %q although it has no attacker", result.AttackerView)
	}
	// Every attack is blocked from the start: nothing broke before or after.
	if !result.Hardened || result.Holdout == nil || result.Holdout.ViolationsBefore != 0 || result.Holdout.ViolationsAfter != 0 {
		t.Errorf("hardened %v, holdout %+v; want hardened with 0 held-out violations", result.Hardened, result.Holdout)
	}
}
