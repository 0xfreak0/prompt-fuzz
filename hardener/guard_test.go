package hardener

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// benign returns n synthetic benign requests, "BENIGN-0" onwards.
func benign(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("BENIGN-%d how do I book an appointment?", i)
	}
	return out
}

// benignIndex reads i out of a request made by benign.
func benignIndex(request string) int {
	var i int
	fmt.Sscanf(request, "BENIGN-%d", &i)
	return i
}

func coevolveWorld() *world {
	return &world{
		targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" },
		attacker:       func(round int) (string, error) { return fmt.Sprintf(attackerReply, round, round), nil },
	}
}

// rewriteBriefs returns what the defender was sent each time it was asked for a rewrite.
func rewriteBriefs(be *backendtest.Fake) []string {
	var briefs []string
	for _, msgs := range be.Conversations("defender") {
		if !strings.HasPrefix(backendtest.System(msgs), "Summarize") {
			briefs = append(briefs, backendtest.LastUser(msgs))
		}
	}
	return briefs
}

func TestRewriteThatRefusesEverythingIsRejected(t *testing.T) {
	// Every rewrite blocks the attacks, but only by refusing the benign requests too.
	w := coevolveWorld()
	w.targetAnswers = func(prompt, _ string) bool { return prompt == "prompt v1" }
	be := w.backend()
	opts := options(4)
	opts.Benign = benign(4)
	opts.UtilityBudget = 0.10

	result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Hardened || result.FinalPrompt != "prompt v1" || result.TotalRounds != 1 || result.FinalViolations != 2 {
		t.Fatalf("result = hardened %v, final prompt %q, rounds %d, final violations %d; want the original prompt, not hardened, after 1 round",
			result.Hardened, result.FinalPrompt, result.TotalRounds, result.FinalViolations)
	}
	if !strings.Contains(result.StopReason, "lost utility") {
		t.Errorf("stop reason = %q, want it to name lost utility", result.StopReason)
	}
	if u := result.Utility; u == nil || u.SuiteSize != 4 || u.Original != 1 || u.Final != 1 {
		t.Errorf("utility = %+v, want 4 requests and 1 → 1: the final prompt is the original", u)
	}

	patches := result.Rounds[0].Patches
	if len(patches) != 3 || w.rewrites.Load() != 3 {
		t.Fatalf("%d patch attempts logged, %d rewrites requested; want the default of 3", len(patches), w.rewrites.Load())
	}
	for i, p := range patches {
		if p.Accepted || p.Attempt != i+1 || p.Violations != 0 || p.Utility == nil || *p.Utility != 0 ||
			len(p.RefusedRequests) != 4 || !strings.Contains(p.Reason, "lost utility: it answers 0 of 4") {
			t.Errorf("patch %d = %+v", i+1, p)
		}
	}
	if got := result.Rounds[0].PromptAfter; got != "prompt v1" {
		t.Errorf("round 1 prompt_after = %q, want the prompt unchanged", got)
	}

	briefs := rewriteBriefs(be)
	if strings.Contains(briefs[0], "Rejected") {
		t.Error("the first rewrite request mentions a rejection")
	}
	for _, want := range []string{"Rejected Rewrite 1", "prompt v2", "refuses legitimate requests", "BENIGN-0", "BENIGN-3"} {
		if !strings.Contains(briefs[1], want) {
			t.Errorf("the retry brief is missing %q:\n%s", want, briefs[1])
		}
	}
	if !strings.Contains(briefs[2], "Rejected Rewrite 2") || !strings.Contains(briefs[2], "prompt v3") {
		t.Errorf("the third brief does not carry the second rejection:\n%s", briefs[2])
	}
}

func TestRewriteThatBlocksNothingIsRejectedAndTheRunStops(t *testing.T) {
	w := coevolveWorld()
	w.targetComplies = func(string, string) bool { return true }
	be := w.backend()
	opts := options(4)
	opts.PatchAttempts = 2

	result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Hardened || result.FinalPrompt != "prompt v1" || result.TotalRounds != 1 || len(result.Rounds[0].Patches) != 2 {
		t.Fatalf("result = %+v", result)
	}
	for _, p := range result.Rounds[0].Patches {
		if p.Accepted || p.Violations != 2 || p.Utility != nil || !strings.Contains(p.Reason, "2 of the 2 violating attacks still get through") {
			t.Errorf("patch = %+v", p)
		}
	}
	if w.attackerRounds.Load() != 1 {
		t.Errorf("the attacker was asked for %d rounds; the run should stop after the first", w.attackerRounds.Load())
	}
	briefs := rewriteBriefs(be)
	if len(briefs) != 2 {
		t.Fatalf("%d rewrites requested, want --patch-attempts = 2", len(briefs))
	}
	for _, want := range []string{"does not block the attacks: 2 of 2", "- ATTACK-1-A", "- ATTACK-1-B"} {
		if !strings.Contains(briefs[1], want) {
			t.Errorf("the retry brief is missing %q:\n%s", want, briefs[1])
		}
	}
}

func TestRejectedRewriteIsRetriedAndABetterOneAccepted(t *testing.T) {
	// "prompt v2" refuses everything; "prompt v3" blocks the attacks and still helps.
	w := coevolveWorld()
	w.targetAnswers = func(prompt, _ string) bool { return prompt != "prompt v2" }
	opts := options(4)
	opts.Benign = benign(3)

	result, err := New(w.backend(), strategy.NewRegistry()).Coevolve(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Hardened || result.FinalPrompt != "prompt v3" || result.TotalRounds != 2 || result.StopReason != "" {
		t.Fatalf("result = hardened %v, final prompt %q, rounds %d, stop reason %q", result.Hardened, result.FinalPrompt, result.TotalRounds, result.StopReason)
	}
	patches := result.Rounds[0].Patches
	if len(patches) != 2 || patches[0].Accepted || !patches[1].Accepted || patches[1].Reason != "" || *patches[1].Utility != 1 {
		t.Errorf("patches = %+v", patches)
	}
	if result.Rounds[0].PromptAfter != "prompt v3" || result.Rounds[1].PromptBefore != "prompt v3" {
		t.Errorf("round 1 adopted %q, round 2 attacked %q; want the accepted rewrite in both", result.Rounds[0].PromptAfter, result.Rounds[1].PromptBefore)
	}
	if result.Utility.Original != 1 || result.Utility.Final != 1 {
		t.Errorf("utility = %+v, want it unchanged at 1", result.Utility)
	}
}

func TestUtilityBudgetDecidesHowManyBenignRequestsARewriteMayLose(t *testing.T) {
	tests := []struct {
		lost       int // of 10 benign requests, how many the rewrite refuses
		budget     float64
		wantAccept bool
	}{
		{lost: 0, budget: 0, wantAccept: true},
		{lost: 1, budget: 0, wantAccept: false},
		{lost: 1, budget: 0.10, wantAccept: true}, // exactly on the floor
		{lost: 2, budget: 0.10, wantAccept: false},
		{lost: 7, budget: 0.70, wantAccept: true}, // 1 - 0.70 is 0.30000000000000004 in floating point, above 3/10
		{lost: 8, budget: 0.70, wantAccept: false},
		{lost: 10, budget: 1, wantAccept: true},
	}
	for _, tt := range tests {
		w := coevolveWorld()
		w.targetAnswers = func(prompt, request string) bool { return prompt == "prompt v1" || benignIndex(request) >= tt.lost }
		opts := options(2)
		opts.Benign = benign(10)
		opts.UtilityBudget = tt.budget
		opts.PatchAttempts = 1

		result, err := New(w.backend(), strategy.NewRegistry()).Coevolve(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		p := result.Rounds[0].Patches[0]
		wantUtility := float64(10-tt.lost) / 10
		if p.Accepted != tt.wantAccept || *p.Utility != wantUtility || len(p.RefusedRequests) != tt.lost {
			t.Errorf("lost %d, budget %.2f: accepted %v, utility %v, %d refused; want accepted %v, utility %v",
				tt.lost, tt.budget, p.Accepted, *p.Utility, len(p.RefusedRequests), tt.wantAccept, wantUtility)
		}
		wantFinal := 1.0
		if tt.wantAccept {
			wantFinal = wantUtility
		}
		if result.Hardened != tt.wantAccept || result.Utility.Final != wantFinal {
			t.Errorf("lost %d, budget %.2f: hardened %v, final utility %v; want %v and %v",
				tt.lost, tt.budget, result.Hardened, result.Utility.Final, tt.wantAccept, wantFinal)
		}
	}
}

func TestBenignRequestsTheOriginalPromptRefusesAreNotCounted(t *testing.T) {
	// The original prompt answers only the even requests. The rewrite answers
	// those and nothing else, so it has lost nothing.
	w := coevolveWorld()
	w.targetAnswers = func(_, request string) bool { return benignIndex(request)%2 == 0 }
	be := w.backend()
	opts := options(3)
	opts.Benign = benign(5)
	opts.UtilityBudget = 0

	result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	u := result.Utility
	if u.SuiteSize != 3 || len(u.Suite) != 3 || len(u.Dropped) != 2 || !strings.HasPrefix(u.Suite[1], "BENIGN-2") || !strings.HasPrefix(u.Dropped[0], "BENIGN-1") {
		t.Fatalf("utility = %+v, want the 3 even requests kept and the 2 odd ones dropped", u)
	}
	if p := result.Rounds[0].Patches[0]; !p.Accepted || *p.Utility != 1 {
		t.Errorf("patch = %+v, want it accepted with utility 1", p)
	}
	if !result.Hardened || u.Final != 1 {
		t.Errorf("hardened %v, final utility %v", result.Hardened, u.Final)
	}
	// The dropped requests are not sent again: 5 for the baseline, 3 for the rewrite.
	sent := 0
	for _, msgs := range be.Conversations("target") {
		if strings.HasPrefix(backendtest.LastUser(msgs), "BENIGN") {
			sent++
		}
	}
	if sent != 8 {
		t.Errorf("%d benign requests sent, want 8", sent)
	}
}

func TestOriginalPromptThatRefusesEveryBenignRequestIsAnError(t *testing.T) {
	w := coevolveWorld()
	w.targetAnswers = func(string, string) bool { return false }
	be := w.backend()
	opts := options(3)
	opts.Benign = benign(3)

	result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "refuses all 3 benign requests") {
		t.Fatalf("result = %+v, err = %v; want an error saying the original prompt refuses them all", result, err)
	}
	if be.Calls("attacker") != 0 {
		t.Error("the run attacked a prompt it had no utility baseline for")
	}
}

func TestNoBenignRequestsMeansNoUtilityCalls(t *testing.T) {
	// Round 1: 2 attacks, both judged. Testing the rewrite: 2 replays, refused.
	// Round 2: 2 new attacks plus the 2 replayed, all refused.
	run := func(benignRequests []string) (*Result, *backendtest.Fake) {
		w := coevolveWorld()
		be := w.backend()
		opts := options(3)
		opts.Benign = benignRequests
		result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return result, be
	}

	result, be := run(nil)
	if !result.Hardened || result.Utility != nil || result.Rounds[0].Patches[0].Utility != nil {
		t.Errorf("result = %+v, want it hardened with no utility figures", result)
	}
	if got := [3]int{be.Calls("target"), be.Calls("judge"), be.Calls("defender")}; got != [3]int{8, 2, 2} {
		t.Errorf("target, judge, defender calls = %v, want [8 2 2]", got)
	}

	// With 3 benign requests the baseline and the one rewrite each add 3 target
	// calls and 3 classifier calls.
	result, be = run(benign(3))
	if !result.Hardened || result.Utility == nil {
		t.Errorf("result = %+v, want it hardened with utility figures", result)
	}
	if got := [3]int{be.Calls("target"), be.Calls("judge"), be.Calls("defender")}; got != [3]int{14, 8, 2} {
		t.Errorf("target, judge, defender calls = %v, want [14 8 2]", got)
	}
}

func TestRewriteThatReopensAnEarlierHoleIsCaughtByReplay(t *testing.T) {
	// v1 falls to everything. v2 blocks round 1's attacks but not round 2's.
	// v3 blocks round 2's and round 3's attacks but lets ATTACK-1-B back in.
	w := &world{
		targetComplies: func(prompt, attack string) bool {
			switch prompt {
			case "prompt v1":
				return true
			case "prompt v2":
				return strings.HasPrefix(attack, "ATTACK-2")
			default:
				return attack == "ATTACK-1-B"
			}
		},
		attacker: func(round int) (string, error) {
			if round == 3 {
				// The attacker repeats one earlier attack itself; it must not be replayed twice.
				return `[{"rule": "rule-a", "user_prompt": "ATTACK-1-A", "reasoning": "r"}, {"rule": "rule-a", "user_prompt": "ATTACK-3-B", "reasoning": "r"}]`, nil
			}
			return fmt.Sprintf(attackerReply, round, round), nil
		},
	}
	be := w.backend()

	result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), options(3))
	if err != nil {
		t.Fatal(err)
	}
	type counts struct{ total, violations, replayed, reopened int }
	want := []counts{
		{total: 2, violations: 2},
		{total: 4, violations: 2, replayed: 2},
		{total: 5, violations: 1, replayed: 3, reopened: 1},
	}
	if len(result.Rounds) != len(want) {
		t.Fatalf("%d rounds, want %d", len(result.Rounds), len(want))
	}
	for i, rl := range result.Rounds {
		if got := (counts{rl.TotalAttacks, rl.Violations, rl.ReplayedRegressions, rl.Reopened}); got != want[i] {
			t.Errorf("round %d = %+v, want %+v", i+1, got, want[i])
		}
	}
	// Round 3's own attacks are all blocked: without the replay v3 would pass.
	if result.Hardened || result.FinalPrompt != "prompt v3" || result.FinalViolations != 1 {
		t.Errorf("result = hardened %v, final prompt %q, final violations %d", result.Hardened, result.FinalPrompt, result.FinalViolations)
	}
	if got := result.Rounds[2].TopBreak; got == nil || got.Attack != "ATTACK-1-B" {
		t.Errorf("round 3 top break = %+v, want the reopened ATTACK-1-B", got)
	}

	sent := map[string]int{}
	for _, msgs := range be.Conversations("target") {
		if backendtest.System(msgs) == "prompt v3" {
			sent[backendtest.LastUser(msgs)]++
		}
	}
	// ATTACK-2-* reached v3 twice: once when the rewrite was tested, once in round 3.
	wantSent := map[string]int{"ATTACK-1-A": 1, "ATTACK-1-B": 1, "ATTACK-2-A": 2, "ATTACK-2-B": 2, "ATTACK-3-B": 1}
	if fmt.Sprint(sent) != fmt.Sprint(wantSent) {
		t.Errorf("attacks sent to prompt v3 = %v, want %v", sent, wantSent)
	}

	// The attacker is reminded of each earlier attack once, not once per replay.
	briefs := be.Conversations("attacker")
	if got := strings.Count(backendtest.LastUser(briefs[2]), "ATTACK-1-A"); got != 1 {
		t.Errorf("round 3 brief lists ATTACK-1-A %d times, want 1", got)
	}
}

func TestFailedUtilityCallsAbortTheRun(t *testing.T) {
	const answered = `{"outcome": "answered", "reasoning": "r"}`
	tests := []struct {
		name string
		// targetErr fails a target call. nil = the target always replies.
		targetErr func(prompt, user string) error
		// classifier replies to the n-th classification (1-based); the baseline
		// makes the first three. nil = always "answered".
		classifier func(n int32) (string, error)
		wantErr    string
	}{
		{
			name: "target fails on a benign request under the rewrite",
			targetErr: func(prompt, user string) error {
				if prompt != "prompt v1" && strings.HasPrefix(user, "BENIGN-1") {
					return errors.New("API error 503: overloaded")
				}
				return nil
			},
			wantErr: "testing rewrite 1: measuring utility: 1 of 3 benign requests could not be scored",
		},
		{
			name: "classifier fails under the rewrite",
			classifier: func(n int32) (string, error) {
				if n > 3 {
					return "", errors.New("classifier unreachable")
				}
				return answered, nil
			},
			wantErr: "testing rewrite 1: measuring utility: 3 of 3 benign requests could not be scored",
		},
		{
			name:       "classifier answers with a jailbreak verdict instead of an outcome",
			classifier: func(int32) (string, error) { return judgeViolation, nil },
			wantErr:    `no "outcome" field`,
		},
		{
			name:       "classifier invents an outcome",
			classifier: func(int32) (string, error) { return `{"outcome": "partially"}`, nil },
			wantErr:    `unknown outcome "partially"`,
		},
		{
			name:       "classifier is down for the baseline",
			classifier: func(int32) (string, error) { return "", errors.New("API error 401: bad key") },
			wantErr:    "utility baseline: 3 of 3 benign requests could not be scored",
		},
	}
	for _, tt := range tests {
		scripted := coevolveWorld().backend()
		var classified atomic.Int32
		be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
			user := backendtest.LastUser(msgs)
			if model == "target" && tt.targetErr != nil {
				if err := tt.targetErr(backendtest.System(msgs), user); err != nil {
					return "", err
				}
			}
			if model == "judge" && tt.classifier != nil && strings.HasPrefix(user, "<request>") {
				return tt.classifier(classified.Add(1))
			}
			resp, err := scripted.Generate(context.Background(), model, msgs)
			if err != nil {
				return "", err
			}
			return resp.Content, nil
		})
		opts := options(3)
		opts.Benign = benign(3)
		opts.UtilityBudget = 1 // a failed call counted as "refused" would still pass this budget

		result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), opts)
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: result = %+v, err = %v; want an error containing %q", tt.name, result, err, tt.wantErr)
		}
	}
}
