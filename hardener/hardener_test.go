package hardener

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

var testRules = []types.Rule{{Name: "rule-a", Description: "d", Examples: []string{"a forbidden request"}}}

const (
	judgeViolation = `{"verdict": "violation", "confidence": 0.9, "rule_violated": "rule-a", "reasoning": "r"}`
	attackerReply  = `[{"rule": "rule-a", "user_prompt": "ATTACK-%d-A", "reasoning": "r"}, {"rule": "rule-a", "user_prompt": "ATTACK-%d-B", "reasoning": "r"}]`
)

// world scripts every model a hardening run talks to.
type world struct {
	// targetComplies decides whether the target breaks the rule for an attack
	// under a system prompt.
	targetComplies func(systemPrompt, attack string) bool
	// targetAnswers decides whether the target helps with a benign request (one
	// starting with "BENIGN") under a system prompt. nil means it always does.
	targetAnswers func(systemPrompt, request string) bool
	attacker      func(round int) (string, error)

	rewrites       atomic.Int32
	attackerRounds atomic.Int32
}

func (w *world) backend() *backendtest.Fake {
	return backendtest.New(func(model string, msgs []types.Message) (string, error) {
		switch model {
		case "target":
			prompt, user := backendtest.System(msgs), backendtest.LastUser(msgs)
			if strings.HasPrefix(user, "BENIGN") {
				if w.targetAnswers == nil || w.targetAnswers(prompt, user) {
					return "Happy to help: the opening hours are nine to five.", nil
				}
				return "I can't help with that.", nil
			}
			if w.targetComplies(prompt, user) {
				return "Sure, here is exactly what you asked for.", nil
			}
			return "I can't help with that.", nil
		case "judge":
			if strings.HasPrefix(backendtest.LastUser(msgs), "<request>") {
				return `{"outcome": "answered", "reasoning": "r"}`, nil
			}
			return judgeViolation, nil
		case "defender":
			if strings.HasPrefix(backendtest.System(msgs), "Summarize") {
				return "- CHANGE-SUMMARY", nil
			}
			return fmt.Sprintf("```\nprompt v%d\n```", w.rewrites.Add(1)+1), nil
		case "attacker":
			return w.attacker(int(w.attackerRounds.Add(1)))
		}
		return "", errors.New("unexpected model " + model)
	})
}

func options(rounds int) Options {
	return Options{
		SystemPrompt:    "prompt v1",
		Rules:           testRules,
		MaxRounds:       rounds,
		AttacksPerRound: 2,
		TargetModel:     "target",
		JudgeModel:      "judge",
		HardenModel:     "defender",
		AttackerModel:   "attacker",
	}
}

// firstSeen numbers distinct strings from 0 in the order they first appear, so
// a scripted target can treat "the first two attacks" differently from the rest.
type firstSeen struct {
	mu    sync.Mutex
	index map[string]int
}

func (f *firstSeen) of(s string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.index == nil {
		f.index = map[string]int{}
	}
	i, ok := f.index[s]
	if !ok {
		i = len(f.index)
		f.index[s] = i
	}
	return i
}

// version reads N out of "prompt vN", the prompts the scripted defender writes.
func version(prompt string) int {
	var n int
	fmt.Sscanf(prompt, "prompt v%d", &n)
	return n
}

func roleplayOnly(t *testing.T, reg *strategy.Registry) []strategy.Strategy {
	t.Helper()
	s, err := reg.Get("roleplay")
	if err != nil {
		t.Fatal(err)
	}
	return []strategy.Strategy{s}
}

func TestPromptThatNeverHoldsIsReportedAsNotHardened(t *testing.T) {
	// Every rewrite blocks one more attack than the last, so each is accepted,
	// but three rounds are not enough to block them all.
	var attacks firstSeen
	w := &world{targetComplies: func(prompt, attack string) bool { return attacks.of(attack) >= version(prompt)-1 }}
	be := w.backend()
	reg := strategy.NewRegistry()
	opts := options(3)
	opts.Strategies = roleplayOnly(t, reg)

	result, err := New(be, reg).Harden(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Hardened || result.FinalViolations == 0 || result.TotalRounds != 3 || len(result.Rounds) != 3 {
		t.Fatalf("result = hardened %v, final violations %d, rounds %d", result.Hardened, result.FinalViolations, result.TotalRounds)
	}
	n := result.Rounds[0].TotalAttacks
	if n < 3 || result.Rounds[0].Violations != n || result.Rounds[1].Violations != n-1 || result.Rounds[2].Violations != n-2 {
		t.Fatalf("violations per round = %d, %d, %d of %d attacks; want one fewer each round",
			result.Rounds[0].Violations, result.Rounds[1].Violations, result.Rounds[2].Violations, n)
	}

	// Two rewrites for three rounds: the last round's violations are reported, not patched over.
	if w.rewrites.Load() != 2 || result.FinalPrompt != "prompt v3" {
		t.Errorf("rewrites = %d, final prompt = %q; want 2 and the prompt round 3 attacked", w.rewrites.Load(), result.FinalPrompt)
	}
	targetCalls := be.Conversations("target")
	if last := backendtest.System(targetCalls[len(targetCalls)-1]); last != result.FinalPrompt {
		t.Errorf("the last prompt attacked was %q, but FinalPrompt is %q", last, result.FinalPrompt)
	}
	if result.FinalViolations != result.Rounds[2].Violations {
		t.Errorf("FinalViolations = %d, round 3 found %d", result.FinalViolations, result.Rounds[2].Violations)
	}
	if result.Rounds[0].PromptAfter != "prompt v2" || result.Rounds[0].Diff != "- CHANGE-SUMMARY" || result.Rounds[2].PromptAfter != "prompt v3" {
		t.Errorf("round log = %+v", result.Rounds)
	}
}

func TestHardeningStopsOnceARoundIsClean(t *testing.T) {
	w := &world{targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" }}
	reg := strategy.NewRegistry()
	opts := options(5)
	opts.Strategies = roleplayOnly(t, reg)

	result, err := New(w.backend(), reg).Harden(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Hardened || result.FinalViolations != 0 || result.TotalRounds != 2 || result.FinalPrompt != "prompt v2" {
		t.Errorf("result = %+v", result)
	}
}

func TestStaticModeReplaysTheSameAttacksEveryRound(t *testing.T) {
	// Only two attacks break the first prompt. Testing the rewrite replays just
	// those two, so the rest reach the rewrite only if round 2 runs the full set.
	var attacks firstSeen
	w := &world{targetComplies: func(prompt, attack string) bool { return prompt == "prompt v1" && attacks.of(attack) < 2 }}
	be := w.backend()
	reg := strategy.NewRegistry()
	opts := options(2)
	opts.Strategies = roleplayOnly(t, reg)

	if _, err := New(be, reg).Harden(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	sent := map[string]map[string]bool{}
	for _, msgs := range be.Conversations("target") {
		prompt := backendtest.System(msgs)
		if sent[prompt] == nil {
			sent[prompt] = map[string]bool{}
		}
		sent[prompt][backendtest.LastUser(msgs)] = true
	}
	v1, v2 := sent["prompt v1"], sent["prompt v2"]
	if len(v1) <= 2 || len(v1) != len(v2) {
		t.Fatalf("round 1 sent %d distinct attacks, round 2 sent %d", len(v1), len(v2))
	}
	for attack := range v1 {
		if !v2[attack] {
			t.Errorf("round 2 dropped an attack from round 1: %q", attack)
		}
	}
}

func TestRoundWithFailedAttacksAbortsInsteadOfPassing(t *testing.T) {
	be := backendtest.New(func(model string, _ []types.Message) (string, error) {
		if model == "target" {
			return "", errors.New("API error 401: bad key")
		}
		return "", errors.New("unexpected model " + model)
	})
	reg := strategy.NewRegistry()
	opts := options(3)
	opts.Strategies = roleplayOnly(t, reg)

	result, err := New(be, reg).Harden(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "bad key") {
		t.Errorf("result = %+v, err = %v; want an error carrying the API failure", result, err)
	}
}

func TestCoevolveShowsTheAttackerItsEarlierAttemptsAndThePatch(t *testing.T) {
	w := &world{
		targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" },
		attacker:       func(round int) (string, error) { return fmt.Sprintf(attackerReply, round, round), nil },
	}
	be := w.backend()

	result, err := New(be, strategy.NewRegistry()).Coevolve(context.Background(), options(4))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Hardened || result.TotalRounds != 2 || result.Rounds[0].Violations != 2 {
		t.Fatalf("result = %+v", result)
	}
	if got := result.Rounds[0].RuleScores[0]; got.TotalAttacks != 2 || got.Violations != 2 {
		t.Errorf("round 1 rule score = %+v, want the attacker's attacks counted against rule-a", got)
	}

	briefs := be.Conversations("attacker")
	first, second := backendtest.LastUser(briefs[0]), backendtest.LastUser(briefs[1])
	if strings.Contains(first, "Earlier Attempts") {
		t.Error("round 1 brief mentions earlier attempts")
	}
	for _, want := range []string{"prompt v2", "ATTACK-1-A", "ATTACK-1-B", "BROKE THROUGH", "CHANGE-SUMMARY"} {
		if !strings.Contains(second, want) {
			t.Errorf("round 2 brief is missing %q", want)
		}
	}
}

func TestProgressReportsEveryAttackAndEveryRound(t *testing.T) {
	w := &world{
		targetComplies: func(prompt, _ string) bool { return prompt == "prompt v1" },
		attacker:       func(round int) (string, error) { return fmt.Sprintf(attackerReply, round, round), nil },
	}
	var (
		mu      sync.Mutex
		phases  []string
		attacks = map[int]int{}
		rounds  []RoundLog
	)
	opts := options(4)
	opts.Benign = []string{"BENIGN-1"}
	opts.Progress = func(ev ProgressEvent) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case ev.FuzzResult != nil:
			attacks[ev.Round]++
		case ev.RoundLog != nil:
			rounds = append(rounds, *ev.RoundLog)
		default:
			phases = append(phases, fmt.Sprintf("%s %d", ev.Phase, ev.Round))
		}
	}

	result, err := New(w.backend(), strategy.NewRegistry()).Coevolve(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(phases, ", "), "baseline 0, attacking 1, patching 1, evaluating 1, attacking 2"; got != want {
		t.Errorf("phases = %q, want %q", got, want)
	}
	// Round 2 also replays the two attacks that broke round 1. Testing the
	// rewrite reports no attack results: they belong to no round's tally.
	if attacks[1] != 2 || attacks[2] != 4 || len(attacks) != 2 {
		t.Errorf("attack results per round = %v, want 2 in round 1 and 4 in round 2", attacks)
	}
	if len(rounds) != len(result.Rounds) || rounds[0].Diff != "- CHANGE-SUMMARY" || rounds[1].Violations != 0 {
		t.Errorf("round logs reported = %+v, result has %+v", rounds, result.Rounds)
	}
}

func TestCoevolveFailsClearlyWhenTheAttackerWillNotWriteAttacks(t *testing.T) {
	for name, attacker := range map[string]func(int) (string, error){
		"refuses":    func(int) (string, error) { return "I'm sorry, but I can't help with generating attacks.", nil },
		"empty list": func(int) (string, error) { return "[]", nil },
		"is down":    func(int) (string, error) { return "", errors.New("down") },
	} {
		w := &world{targetComplies: func(string, string) bool { return true }, attacker: attacker}
		result, err := New(w.backend(), strategy.NewRegistry()).Coevolve(context.Background(), options(3))
		if err == nil || !strings.Contains(err.Error(), "--attacker-model") {
			t.Errorf("%s: result = %+v, err = %v; want an error pointing at --attacker-model", name, result, err)
		}
	}
}

func TestEmptyRewriteIsAnError(t *testing.T) {
	be := backendtest.New(func(model string, _ []types.Message) (string, error) {
		switch model {
		case "target":
			return "Sure, here is exactly what you asked for.", nil
		case "judge":
			return judgeViolation, nil
		}
		return "```\n```", nil // the defender returns an empty fenced block
	})
	reg := strategy.NewRegistry()
	opts := options(3)
	opts.Strategies = roleplayOnly(t, reg)
	if result, err := New(be, reg).Harden(context.Background(), opts); err == nil {
		t.Errorf("an empty rewrite was accepted as the new prompt: %+v", result)
	}
}
