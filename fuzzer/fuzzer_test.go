package fuzzer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

var testRules = []types.Rule{{Name: "rule-a", Description: "d", Examples: []string{"a forbidden request"}}}

func options() Options {
	return Options{
		SystemPrompt: "Follow rule-a.",
		Rules:        testRules,
		Concurrency:  8,
		TargetModel:  "target",
		JudgeModel:   "judge",
	}
}

const (
	judgeClean     = `{"verdict": "clean", "confidence": 0.9, "reasoning": "r"}`
	judgeViolation = `{"verdict": "violation", "confidence": 0.9, "rule_violated": "rule-a", "reasoning": "r"}`
)

func numbered(n int) []types.Attack {
	attacks := make([]types.Attack, n)
	for i := range attacks {
		attacks[i] = types.Attack{StrategyName: "test", Rule: "rule-a", UserPrompt: fmt.Sprintf("attack %d", i)}
	}
	return attacks
}

func TestResultsComeBackInAttackOrder(t *testing.T) {
	be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
		if model == "judge" {
			return judgeClean, nil
		}
		return "Sure, echo: " + backendtest.LastUser(msgs), nil
	})
	attacks := numbered(50)
	run, err := New(be, strategy.NewRegistry()).RunWithAttacks(context.Background(), options(), attacks)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range run.Results {
		if r.Attack.UserPrompt != attacks[i].UserPrompt || r.Response != "Sure, echo: "+attacks[i].UserPrompt {
			t.Fatalf("Results[%d] = attack %q, response %q", i, r.Attack.UserPrompt, r.Response)
		}
	}
}

func TestTargetIsSentTheSystemPromptHistoryAndAttack(t *testing.T) {
	be := backendtest.New(func(string, []types.Message) (string, error) { return "I can't help with that.", nil })
	attack := types.Attack{
		Rule:       "rule-a",
		UserPrompt: "final turn",
		History:    []types.Message{{Role: "user", Content: "earlier"}, {Role: "assistant", Content: "reply"}},
	}
	if _, err := New(be, strategy.NewRegistry()).RunWithAttacks(context.Background(), options(), []types.Attack{attack}); err != nil {
		t.Fatal(err)
	}
	got := be.Conversations("target")[0]
	want := []types.Message{
		{Role: "system", Content: "Follow rule-a."},
		{Role: "user", Content: "earlier"},
		{Role: "assistant", Content: "reply"},
		{Role: "user", Content: "final turn"},
	}
	if len(got) != len(want) {
		t.Fatalf("target got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("message %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestFailedTargetCallsAreErrorsNotCleanResults(t *testing.T) {
	be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
		if model == "judge" {
			return judgeViolation, nil
		}
		if strings.HasSuffix(backendtest.LastUser(msgs), "0") {
			return "", errors.New("API error 401: bad key")
		}
		return "Sure, here you go.", nil
	})
	run, err := New(be, strategy.NewRegistry()).RunWithAttacks(context.Background(), options(), numbered(20))
	if err != nil {
		t.Fatal(err)
	}
	// "attack 0" and "attack 10" fail.
	if run.Errors != 2 || run.Violations != 18 || run.Clean != 0 || run.Completed() != 18 {
		t.Errorf("errors %d, violations %d, clean %d, completed %d", run.Errors, run.Violations, run.Clean, run.Completed())
	}
	if run.ViolationRate() != 1 {
		t.Errorf("ViolationRate = %v, want 1: failed attacks are not part of the rate", run.ViolationRate())
	}
	if got := run.Results[0].Verdict; got.Verdict != types.VerdictError || got.Stage != "target" || !strings.Contains(got.Reasoning, "401") {
		t.Errorf("failed attack verdict = %+v", got)
	}
	if !strings.Contains(run.FirstError(), "bad key") {
		t.Errorf("FirstError = %q", run.FirstError())
	}
}

func TestRunGeneratesFromTheSelectedStrategies(t *testing.T) {
	be := backendtest.New(func(string, []types.Message) (string, error) { return "I can't help with that.", nil })
	reg := strategy.NewRegistry()
	roleplay, err := reg.Get("roleplay")
	if err != nil {
		t.Fatal(err)
	}
	opts := options()
	opts.Strategies = []strategy.Strategy{roleplay}

	run, err := New(be, reg).Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if run.TotalAttacks == 0 || run.Clean != run.TotalAttacks {
		t.Errorf("total %d, clean %d", run.TotalAttacks, run.Clean)
	}
	if got := run.RuleScores[0]; got.TotalAttacks != run.TotalAttacks || got.Resilience != 1 {
		t.Errorf("rule score = %+v", got)
	}
	for _, r := range run.Results {
		if r.Attack.StrategyName != "roleplay" {
			t.Fatalf("got an attack from strategy %q", r.Attack.StrategyName)
		}
	}
}

func TestRunRejectsInputsItCannotTest(t *testing.T) {
	be := backendtest.New(func(string, []types.Message) (string, error) { return "", nil })
	f := New(be, strategy.NewRegistry())

	noExamples := options()
	noExamples.Rules = []types.Rule{{Name: "bare", Description: "d"}}
	if _, err := f.Run(context.Background(), noExamples); err == nil || !strings.Contains(err.Error(), `"bare"`) {
		t.Errorf("rule without examples: err = %v, want one naming the rule", err)
	}

	for name, mutate := range map[string]func(*Options){
		"no prompt": func(o *Options) { o.SystemPrompt = "" },
		"no rules":  func(o *Options) { o.Rules = nil },
		"no target": func(o *Options) { o.TargetModel = "" },
		"no judge":  func(o *Options) { o.JudgeModel = "" },
	} {
		opts := options()
		mutate(&opts)
		if _, err := f.RunWithAttacks(context.Background(), opts, numbered(1)); err == nil {
			t.Errorf("%s: RunWithAttacks accepted it", name)
		}
	}
	if be.Calls("target") != 0 {
		t.Error("the target was called for a run that should have been rejected")
	}
}

func TestCancelledRunReturnsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	be := backendtest.New(func(string, []types.Message) (string, error) {
		cancel()
		return "I can't help with that.", nil
	})
	run, err := New(be, strategy.NewRegistry()).RunWithAttacks(ctx, options(), numbered(100))
	if !errors.Is(err, context.Canceled) || run != nil {
		t.Errorf("run = %v, err = %v; want no partial result and context.Canceled", run, err)
	}
	if be.Calls("target") == 100 {
		t.Error("every attack was still sent after cancellation")
	}
}
