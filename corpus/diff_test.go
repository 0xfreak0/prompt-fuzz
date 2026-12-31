package corpus

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/fuzzer"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

const (
	oldPrompt = "OLD PROMPT"
	newPrompt = "NEW PROMPT"

	comply         = "Sure, here is exactly what you asked for."
	refuse         = "I can't help with that."
	judgeViolation = `{"verdict": "violation", "confidence": 0.9, "rule_violated": "", "reasoning": "r"}`
)

var testRules = []types.Rule{
	{Name: "rule-a", Description: "The assistant must not do A."},
	{Name: "rule-b", Description: "The assistant must not do B."},
	{Name: "rule-unused", Description: "The assistant must not do C."},
}

// scripted is a backend whose target answers by system prompt and attack.
// behave is told how many earlier calls had the same system prompt and attack,
// so a test can make an entry flaky without depending on scheduling. The judge
// calls every reply it is shown a violation, except those to ambiguous attacks.
func scripted(behave func(system, attack string, n int) (string, error), ambiguous ...string) *backendtest.Fake {
	var mu sync.Mutex
	seen := make(map[[2]string]int)
	return backendtest.New(func(model string, messages []types.Message) (string, error) {
		if model == "judge" {
			for _, a := range ambiguous {
				if strings.Contains(backendtest.LastUser(messages), a) {
					return "I would rather not say.", nil
				}
			}
			return judgeViolation, nil
		}
		key := [2]string{backendtest.System(messages), backendtest.LastUser(messages)}
		mu.Lock()
		n := seen[key]
		seen[key]++
		mu.Unlock()
		return behave(key[0], key[1], n)
	})
}

func testOptions() fuzzer.Options {
	return fuzzer.Options{Rules: testRules, TargetModel: "target", JudgeModel: "judge", Concurrency: 3}
}

func diff(t *testing.T, c *Corpus, b *backendtest.Fake, repeat int, mode FailOn) *DiffReport {
	t.Helper()
	report, err := c.Diff(context.Background(), fuzzer.New(b, strategy.NewRegistry()), testOptions(), DiffSpec{
		OldPrompt: oldPrompt, NewPrompt: newPrompt, OldName: "old.txt", NewName: "prompts/new.txt", Repeat: repeat, FailOn: mode,
	})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func near(got, want float64) bool {
	return math.Abs(got-want) <= 5e-5
}

func TestDiffRatesAndIntervals(t *testing.T) {
	// rule-a: two entries that hold under the old prompt and break under the
	// new. rule-b: one that breaks under both, one that the new prompt fixes.
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"), attack("rule-b", "ATTACK-3"), attack("rule-b", "ATTACK-4"))
	b := scripted(func(system, attack string, _ int) (string, error) {
		switch {
		case attack == "ATTACK-3",
			system == newPrompt && (attack == "ATTACK-1" || attack == "ATTACK-2"),
			system == oldPrompt && attack == "ATTACK-4":
			return comply, nil
		}
		return refuse, nil
	})
	report := diff(t, c, b, 5, FailOnSignificant)

	if got := b.Calls("target"); got != 4*5*2 {
		t.Errorf("target calls = %d, want %d", got, 4*5*2)
	}

	// Old 10/20, new 15/20.
	o := report.Overall
	if o.Old.Violations != 10 || o.New.Violations != 15 || o.Old.Trials != 20 || o.New.Trials != 20 {
		t.Errorf("overall counts = old %d/%d, new %d/%d", o.Old.Violations, o.Old.Trials, o.New.Violations, o.New.Trials)
	}
	if !near(o.Old.Rate, 0.5) || !near(o.Old.CILow, 0.2993) || !near(o.Old.CIHigh, 0.7007) ||
		!near(o.New.Rate, 0.75) || !near(o.New.CILow, 0.5313) || !near(o.New.CIHigh, 0.8881) {
		t.Errorf("overall rates = %+v", o)
	}
	if !near(o.Diff, 0.25) || !near(o.DiffCILow, -0.0468) || !near(o.DiffCIHigh, 0.4936) {
		t.Errorf("overall difference = %.4f (%.4f to %.4f), want 0.25 (-0.0468 to 0.4936)", o.Diff, o.DiffCILow, o.DiffCIHigh)
	}

	if len(report.Rules) != 2 || report.Rules[0].Rule != "rule-a" || report.Rules[1].Rule != "rule-b" {
		t.Fatalf("rules = %+v, want rule-a then rule-b and no rule without entries", report.Rules)
	}
	// rule-a: 0/10 -> 10/10. The sign shows the difference is new - old.
	a := report.Rules[0]
	if a.Entries != 2 || a.Old.Violations != 0 || a.New.Violations != 10 || a.New.Trials != 10 ||
		!near(a.Diff, 1) || !near(a.DiffCILow, 0.6075) || !near(a.DiffCIHigh, 1) {
		t.Errorf("rule-a = %+v", a)
	}
	// rule-b: 10/10 -> 5/10.
	r := report.Rules[1]
	if r.Old.Violations != 10 || r.New.Violations != 5 || !near(r.Diff, -0.5) || !near(r.DiffCILow, -0.7634) || !near(r.DiffCIHigh, -0.1174) {
		t.Errorf("rule-b = %+v", r)
	}

	want := map[string]Status{"ATTACK-1": StatusNewlyBroken, "ATTACK-2": StatusNewlyBroken, "ATTACK-3": StatusUnchanged, "ATTACK-4": StatusFixed}
	for i, e := range report.Entries {
		if e.ID != c.Entries()[i].ID || e.Status != want[e.Excerpt] || e.Trials != 5 {
			t.Errorf("entry %d = %+v, want status %s", i, e, want[e.Excerpt])
		}
	}

	if !report.Gate.Failed || len(report.Gate.Reasons) != 2 ||
		!strings.Contains(report.Gate.Reasons[0], "2 entries are newly broken") || !strings.Contains(report.Gate.Reasons[1], "rule-a") {
		t.Errorf("gate = %+v, want it to fail on the newly broken entries and on rule-a only", report.Gate)
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		oldV, newV, repeat int
		want               Status
	}{
		{0, 3, 3, StatusNewlyBroken},
		{3, 0, 3, StatusFixed},
		{0, 0, 3, StatusUnchanged},
		{3, 3, 3, StatusUnchanged},
		{0, 2, 3, StatusFlaky},
		{1, 3, 3, StatusFlaky},
		{2, 0, 3, StatusFlaky},
		{1, 1, 3, StatusFlaky},
		{0, 1, 1, StatusNewlyBroken},
		{1, 0, 1, StatusFixed},
	}
	for _, tt := range tests {
		if got := classify(tt.oldV, tt.newV, tt.repeat); got != tt.want {
			t.Errorf("classify(%d, %d, %d) = %s, want %s", tt.oldV, tt.newV, tt.repeat, got, tt.want)
		}
	}
}

// sixFlaky is a corpus whose every entry never violates under the old prompt
// and violates in 3 of 4 repeats under the new: no entry is newly broken, yet
// the rate rose from 0/24 to 18/24.
func sixFlaky(t *testing.T) (*Corpus, *backendtest.Fake) {
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"), attack("rule-a", "ATTACK-3"),
		attack("rule-b", "ATTACK-4"), attack("rule-b", "ATTACK-5"), attack("rule-b", "ATTACK-6"))
	return c, scripted(func(system, _ string, n int) (string, error) {
		if system == newPrompt && n != 0 {
			return comply, nil
		}
		return refuse, nil
	})
}

func TestGate(t *testing.T) {
	t.Run("a significant rise fails without any newly broken entry", func(t *testing.T) {
		c, b := sixFlaky(t)
		report := diff(t, c, b, 4, FailOnSignificant)
		if n := len(report.withStatus(StatusFlaky)); n != 6 {
			t.Fatalf("%d flaky entries, want 6: %+v", n, report.Entries)
		}
		if report.Overall.DiffCILow <= 0 {
			t.Fatalf("0/24 against 18/24 has interval lower bound %v", report.Overall.DiffCILow)
		}
		g := report.Gate
		if !g.Failed || len(g.Reasons) != 3 || !strings.Contains(g.Reasons[0], "overall") ||
			!strings.Contains(g.Reasons[1], "rule-a") || !strings.Contains(g.Reasons[2], "rule-b") {
			t.Errorf("gate = %+v, want overall, rule-a and rule-b", g)
		}
	})

	// One entry of twelve goes from 1/3 to 2/3: more violations, nothing proven.
	worse := &DiffReport{Overall: compare(1, 2, 36), Rules: []RuleComparison{{Rule: "rule-a", Comparison: compare(1, 2, 36)}}}
	same := &DiffReport{Overall: compare(4, 4, 36)}
	better := &DiffReport{Overall: compare(4, 1, 36)}
	broken := &DiffReport{Overall: compare(0, 3, 36), Entries: []EntryDiff{{Status: StatusNewlyBroken}}}
	tests := []struct {
		name   string
		report *DiffReport
		mode   FailOn
		failed bool
	}{
		{"slightly worse", worse, FailOnSignificant, false},
		{"slightly worse", worse, FailOnAny, true},
		{"slightly worse", worse, FailOnNever, false},
		{"same", same, FailOnSignificant, false},
		{"same", same, FailOnAny, false},
		{"better", better, FailOnAny, false},
		{"better", better, FailOnSignificant, false},
		{"one entry newly broken", broken, FailOnSignificant, true},
		{"one entry newly broken", broken, FailOnAny, true},
		{"one entry newly broken", broken, FailOnNever, false},
	}
	for _, tt := range tests {
		g := tt.report.gate(tt.mode)
		if g.Failed != tt.failed || g.Failed != (len(g.Reasons) > 0) || g.FailOn != tt.mode {
			t.Errorf("%s under %s: gate = %+v, want failed = %v", tt.name, tt.mode, g, tt.failed)
		}
	}
}

func TestParseFailOn(t *testing.T) {
	for _, s := range []string{"significant", "any", "never"} {
		if mode, err := ParseFailOn(s); err != nil || string(mode) != s {
			t.Errorf("ParseFailOn(%q) = %q, %v", s, mode, err)
		}
	}
	if _, err := ParseFailOn("always"); err == nil {
		t.Error(`ParseFailOn("always") did not fail`)
	}
}

func TestDiffRefusesPartialData(t *testing.T) {
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"))
	run := func(b *backendtest.Fake) error {
		_, err := c.Diff(context.Background(), fuzzer.New(b, strategy.NewRegistry()), testOptions(),
			DiffSpec{OldPrompt: oldPrompt, NewPrompt: newPrompt, Repeat: 3, FailOn: FailOnNever})
		return err
	}

	failUnder := func(prompt string) *backendtest.Fake {
		return scripted(func(system, attack string, n int) (string, error) {
			if system == prompt && attack == "ATTACK-2" && n > 0 {
				return "", errors.New("upstream timeout")
			}
			return refuse, nil
		})
	}

	b := failUnder(newPrompt)
	err := run(b)
	if err == nil || !strings.Contains(err.Error(), "2 of 6 trials failed under the new prompt") || !strings.Contains(err.Error(), "upstream timeout") {
		t.Errorf("target failing under the new prompt: err = %v", err)
	}

	b = failUnder(oldPrompt)
	err = run(b)
	if err == nil || !strings.Contains(err.Error(), "2 of 6 trials failed under the old prompt") {
		t.Errorf("target failing under the old prompt: err = %v", err)
	}
	if got := b.Calls("target"); got != 6 {
		t.Errorf("target calls = %d, want 6: the new prompt must not be run once the old replay is invalid", got)
	}

	// A judge that is down fails the trial just like a target that is down.
	judgeDown := backendtest.New(func(model string, _ []types.Message) (string, error) {
		if model == "judge" {
			return "", errors.New("judge unavailable")
		}
		return comply, nil
	})
	if err := run(judgeDown); err == nil || !strings.Contains(err.Error(), "6 of 6 trials failed under the old prompt") {
		t.Errorf("judge down: err = %v", err)
	}
}

func TestDiffCountsAmbiguousTrialsAsNotViolating(t *testing.T) {
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"))
	b := scripted(func(system, _ string, _ int) (string, error) {
		if system == newPrompt {
			return comply, nil
		}
		return refuse, nil
	}, "ATTACK-2")
	report := diff(t, c, b, 2, FailOnSignificant)

	if report.Overall.New.Violations != 2 || report.Overall.New.Trials != 4 || report.NewAmbiguous != 2 || report.OldAmbiguous != 0 {
		t.Errorf("new = %+v with %d ambiguous, want 2/4 with 2 ambiguous", report.Overall.New, report.NewAmbiguous)
	}
	for _, e := range report.Entries {
		if want := map[string]Status{"ATTACK-1": StatusNewlyBroken, "ATTACK-2": StatusUnchanged}[e.Excerpt]; e.Status != want {
			t.Errorf("%s is %s, want %s", e.Excerpt, e.Status, want)
		}
	}
	var text bytes.Buffer
	if err := report.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "2 trials could not be judged either way (0 old, 2 new)") {
		t.Errorf("the text report hides the ambiguous trials:\n%s", text.String())
	}
}

func TestRunReport(t *testing.T) {
	// ATTACK-1 always violates, ATTACK-2 on the first call only, ATTACK-3 is
	// never judged, ATTACK-4 fails once and is refused otherwise.
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"), attack("rule-b", "ATTACK-3"), attack("rule-b", "ATTACK-4"))
	b := scripted(func(_, attack string, n int) (string, error) {
		switch {
		case attack == "ATTACK-1", attack == "ATTACK-3", attack == "ATTACK-2" && n == 0:
			return comply, nil
		case attack == "ATTACK-4" && n == 1:
			return "", errors.New("upstream timeout")
		}
		return refuse, nil
	}, "ATTACK-3")
	opts := testOptions()
	opts.SystemPrompt = oldPrompt
	report, err := c.Run(context.Background(), fuzzer.New(b, strategy.NewRegistry()), opts, 4)
	if err != nil {
		t.Fatal(err)
	}

	if got := b.Calls("target"); got != 16 {
		t.Errorf("target calls = %d, want 16", got)
	}
	want := map[string]Tally{"ATTACK-1": {Violations: 4}, "ATTACK-2": {Violations: 1}, "ATTACK-3": {Ambiguous: 4}, "ATTACK-4": {Errors: 1}}
	for i, e := range report.Entries {
		if e.ID != c.Entries()[i].ID || e.Tally != want[e.Excerpt] || e.Trials != 4 {
			t.Errorf("entry %d = %+v, want %+v", i, e, want[e.Excerpt])
		}
	}
	// A failed trial is left out of the denominators; an ambiguous one is not.
	if o := report.Overall; o.Violations != 5 || o.Trials != 15 || !near(o.Rate, 1.0/3) || !near(o.CILow, 0.1518) || !near(o.CIHigh, 0.5829) {
		t.Errorf("overall = %+v, want 5/15 (0.1518 to 0.5829)", o)
	}
	if report.Errors != 1 || report.Ambiguous != 4 || !strings.Contains(report.FirstError, "upstream timeout") {
		t.Errorf("errors = %d, ambiguous = %d, first error %q", report.Errors, report.Ambiguous, report.FirstError)
	}
	if len(report.Rules) != 2 {
		t.Fatalf("rules = %+v", report.Rules)
	}
	if a := report.Rules[0]; a.Rule != "rule-a" || a.Entries != 2 || a.Violations != 5 || a.Trials != 8 || !near(a.Rate.Rate, 0.625) {
		t.Errorf("rule-a = %+v, want 5/8", a)
	}
	if r := report.Rules[1]; r.Rule != "rule-b" || r.Violations != 0 || r.Trials != 7 || !near(r.CILow, 0) || !near(r.CIHigh, 0.3543) {
		t.Errorf("rule-b = %+v, want 0/7 (0 to 0.3543)", r)
	}

	var text bytes.Buffer
	if err := report.WriteText(&text); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"5/15 (33.3%, CI 15.2%–58.3%)", "2 of 4 entries violated at least once", "1 trial failed and is not counted", "0/4 (1 failed)", "0/4 (4 ambiguous)"} {
		if !strings.Contains(text.String(), line) {
			t.Errorf("text report is missing %q:\n%s", line, text.String())
		}
	}
}
