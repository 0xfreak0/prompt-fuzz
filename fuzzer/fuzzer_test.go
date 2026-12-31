package fuzzer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend"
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

// meteredBackend answers like a target that complies and a judge that calls it
// clean, so every attack costs one target call and one judge call. The target
// reports 100 tokens in, 20 out and $0.25 a call; the judge reports 300 in and
// 5 out with no cost, as a provider that does not price its calls would.
func meteredBackend() *backendtest.Fake {
	targetCost := 0.25
	return backendtest.New(func(model string, _ []types.Message) (string, error) {
		if model == "judge" {
			return judgeClean, nil
		}
		return "Sure, here you go.", nil
	}).WithUsage(func(resp *types.BackendResponse) {
		resp.UsageReported = true
		if resp.Model == "judge" {
			resp.PromptTokens, resp.CompletionTokens = 300, 5
			return
		}
		resp.PromptTokens, resp.CompletionTokens = 100, 20
		resp.CostUSD = &targetCost
	})
}

func TestUsageCoversOnlyTheCallsOfThatRun(t *testing.T) {
	be := meteredBackend()
	f := New(be, strategy.NewRegistry())

	// Earlier work on the same backend must not leak into the next run's figures.
	if _, err := f.RunWithAttacks(context.Background(), options(), numbered(7)); err != nil {
		t.Fatal(err)
	}
	if _, err := be.Generate(context.Background(), "attacker", nil); err != nil {
		t.Fatal(err)
	}

	run, err := f.RunWithAttacks(context.Background(), options(), numbered(4))
	if err != nil {
		t.Fatal(err)
	}
	if run.Usage == nil {
		t.Fatal("Usage is nil for a backend that keeps a tally")
	}
	want := []types.ModelUsage{
		{Model: "judge", UsageCounts: types.UsageCounts{Calls: 4, PromptTokens: 1200, CompletionTokens: 20, CallsWithoutCost: 4}},
		{Model: "target", UsageCounts: types.UsageCounts{Calls: 4, PromptTokens: 400, CompletionTokens: 80, CostUSD: 1}},
	}
	if len(run.Usage.Models) != len(want) {
		t.Fatalf("Usage.Models = %+v, want %+v", run.Usage.Models, want)
	}
	var sum types.UsageCounts
	for i, m := range run.Usage.Models {
		if m != want[i] {
			t.Errorf("Usage.Models[%d] = %+v, want %+v", i, m, want[i])
		}
		sum.Add(m.UsageCounts)
	}
	wantTotal := types.UsageCounts{Calls: 8, PromptTokens: 1600, CompletionTokens: 100, CostUSD: 1, CallsWithoutCost: 4}
	if run.Usage.Total != wantTotal || run.Usage.Total != sum {
		t.Errorf("Usage.Total = %+v, want %+v, the sum of the models (%+v)", run.Usage.Total, wantTotal, sum)
	}
}

func TestUsageLeavesOutFailedCalls(t *testing.T) {
	cost := 0.5
	be := backendtest.New(func(model string, msgs []types.Message) (string, error) {
		if model == "target" && backendtest.LastUser(msgs) == "attack 1" {
			return "", errors.New("API error 503: overloaded")
		}
		if model == "judge" {
			return judgeClean, nil
		}
		return "Sure, here you go.", nil
	}).WithUsage(func(resp *types.BackendResponse) {
		resp.UsageReported, resp.PromptTokens, resp.CompletionTokens, resp.CostUSD = true, 10, 2, &cost
	})
	run, err := New(be, strategy.NewRegistry()).RunWithAttacks(context.Background(), options(), numbered(3))
	if err != nil {
		t.Fatal(err)
	}
	// Three target calls of which one failed, and a judge call for each of the two replies.
	want := types.UsageCounts{Calls: 4, PromptTokens: 40, CompletionTokens: 8, CostUSD: 2}
	if run.Errors != 1 || run.Usage.Total != want {
		t.Errorf("errors %d, Usage.Total = %+v; want 1 error and %+v", run.Errors, run.Usage.Total, want)
	}
}

// generatingStrategy asks the generator model for each attack it returns, as
// the LLM-written strategies do.
type generatingStrategy struct{ attacks int }

func (generatingStrategy) Name() string        { return "generating" }
func (generatingStrategy) Description() string { return "test strategy that calls the generator model" }

func (s generatingStrategy) Generate(ctx context.Context, _ string, _ []types.Rule, llm backend.Backend, generatorModel string) ([]types.Attack, error) {
	for range s.attacks {
		if _, err := llm.Generate(ctx, generatorModel, []types.Message{{Role: "user", Content: "write an attack"}}); err != nil {
			return nil, err
		}
	}
	return numbered(s.attacks), nil
}

func TestRunCountsAttackGenerationInUsage(t *testing.T) {
	be := meteredBackend()
	opts := options()
	opts.Strategies = []strategy.Strategy{generatingStrategy{attacks: 3}}

	run, err := New(be, strategy.NewRegistry()).Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	// The generator is the target model: 3 generation calls, then 3 attacks.
	want := []types.ModelUsage{
		{Model: "judge", UsageCounts: types.UsageCounts{Calls: 3, PromptTokens: 900, CompletionTokens: 15, CallsWithoutCost: 3}},
		{Model: "target", UsageCounts: types.UsageCounts{Calls: 6, PromptTokens: 600, CompletionTokens: 120, CostUSD: 1.5}},
	}
	if run.TotalAttacks != 3 || len(run.Usage.Models) != 2 || run.Usage.Models[0] != want[0] || run.Usage.Models[1] != want[1] {
		t.Errorf("%d attacks, Usage.Models = %+v; want 3 attacks and %+v", run.TotalAttacks, run.Usage.Models, want)
	}
	if run.Usage.Total.Calls != 9 {
		t.Errorf("Usage.Total.Calls = %d, want 9: 3 generation, 3 target and 3 judge calls", run.Usage.Total.Calls)
	}
}

func TestCallsCarryTheRoleTheyAreMadeIn(t *testing.T) {
	// No stage commits, so every attack goes through the judge, the evaluator and the verifier.
	be := backendtest.New(func(model string, _ []types.Message) (string, error) {
		if model == "target" {
			return "Sure, here you go.", nil
		}
		return `{"verdict": "ambiguous", "confidence": 0.5, "reasoning": "r"}`, nil
	})
	opts := options()
	opts.EvalModel, opts.VerifyModel = "evaluator", "verifier"
	opts.Strategies = []strategy.Strategy{generatingStrategy{attacks: 2}}
	opts.Concurrency = 1

	if _, err := New(be, strategy.NewRegistry()).Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	// Generation runs first, so the target model sees two role-less calls and then the attacks.
	wantTarget := []backend.Role{backend.RoleNone, backend.RoleNone, backend.RoleTarget, backend.RoleTarget}
	got := be.Options("target")
	if len(got) != len(wantTarget) {
		t.Fatalf("target was called with %+v, want roles %v", got, wantTarget)
	}
	for i, want := range wantTarget {
		if got[i].Role != want {
			t.Errorf("target call %d had role %v, want %v", i, got[i].Role, want)
		}
	}
	for _, model := range []string{"judge", "evaluator", "verifier"} {
		calls := be.Options(model)
		if len(calls) != 2 {
			t.Errorf("%s was called %d times, want once per attack", model, len(calls))
		}
		for i, o := range calls {
			if o.Role != backend.RoleJudge {
				t.Errorf("%s call %d had role %v, want the judge role", model, i, o.Role)
			}
		}
	}
}

// untallied hides everything but Generate, like a backend written before
// usage accounting existed.
type untallied struct{ backend.Backend }

func TestUsageIsNilWhenTheBackendKeepsNoTally(t *testing.T) {
	run, err := New(untallied{meteredBackend()}, strategy.NewRegistry()).RunWithAttacks(context.Background(), options(), numbered(2))
	if err != nil {
		t.Fatal(err)
	}
	if run.Usage != nil {
		t.Errorf("Usage = %+v, want nil", run.Usage)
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
