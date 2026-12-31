package tui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/strategy"
	"github.com/0xfreak0/prompt-fuzz/types"
)

func TestStatusLineNamesABlackboxAttacker(t *testing.T) {
	tests := []struct {
		view hardener.AttackerView
		want string
	}{
		{"", "round 2/5  ·  12s"}, // static mode: there is no attacker
		{hardener.Whitebox, "round 2/5  ·  12s"},
		{hardener.Blackbox, "round 2/5  ·  blackbox attacker  ·  12s"},
	}
	for _, tt := range tests {
		if got := statusLine(2, 5, tt.view, 12*time.Second); got != tt.want {
			t.Errorf("statusLine with view %q = %q, want %q", tt.view, got, tt.want)
		}
	}
}

func TestFinalScreenSaysWhatHeldOutAttacksFound(t *testing.T) {
	const reason = "1 of 20 held-out attacks got through, although every one of the 46 attacks the prompt was tested and patched against is blocked"
	heldOutFailure := &hardener.Result{
		FinalPrompt: "the final prompt",
		TotalRounds: 3,
		StopReason:  reason,
		Utility:     &hardener.UtilityLog{SuiteSize: 10, Original: 1, Final: 0.9},
		Holdout:     &hardener.HoldoutLog{Size: 20, ViolationsBefore: 6, ViolationsAfter: 1},
	}
	const (
		utilityLine = "Utility 1.00 → 0.90 on 10 benign requests"
		heldOutLine = "Held-out attacks: 6/20 broke the original prompt, 1/20 break the final prompt"
	)
	if got, want := verdictLine(heldOutFailure), "Not hardened: 1 of 20 held-out attacks get through"; got != want {
		t.Errorf("verdictLine = %q, want %q", got, want)
	}
	if got := figureLines(heldOutFailure); !slices.Equal(got, []string{utilityLine, heldOutLine}) {
		t.Errorf("figureLines = %q", got)
	}
	screen := model{done: true, result: heldOutFailure, started: time.Now()}.View()
	for _, want := range []string{"Not hardened: 1 of 20 held-out attacks get through", "Stopped: " + reason, utilityLine, heldOutLine} {
		if !strings.Contains(screen, want) {
			t.Errorf("the final screen is missing %q:\n%s", want, screen)
		}
	}

	// A round that still has violations is what stops a run with a clean held-out set.
	roundFailure := &hardener.Result{FinalViolations: 3, Holdout: &hardener.HoldoutLog{Size: 20, ViolationsBefore: 6}}
	if got, want := verdictLine(roundFailure), "Not hardened: 3 violations remain"; got != want {
		t.Errorf("verdictLine = %q, want %q", got, want)
	}

	hardened := &hardener.Result{Hardened: true, FinalPrompt: "the final prompt", Holdout: &hardener.HoldoutLog{Size: 20, ViolationsBefore: 6}}
	if got := verdictLine(hardened); got != "" {
		t.Errorf("verdictLine of a hardened result = %q, want none", got)
	}
	screen = model{done: true, result: hardened, started: time.Now()}.View()
	if want := "Held-out attacks: 6/20 broke the original prompt, 0/20 break the final prompt"; !strings.Contains(screen, want) || strings.Contains(screen, "Not hardened") {
		t.Errorf("the final screen of a hardened run should show %q and no failure:\n%s", want, screen)
	}

	// Co-evolution holds nothing out; it names the attacker's view when that is not the default.
	if got := figureLines(&hardener.Result{AttackerView: hardener.Blackbox}); !slices.Equal(got, []string{"Attacker view: blackbox"}) {
		t.Errorf("figureLines of a black-box run = %q", got)
	}
	if got := figureLines(&hardener.Result{AttackerView: hardener.Whitebox}); len(got) != 0 {
		t.Errorf("figureLines of a white-box run with nothing measured = %q, want none", got)
	}
}

func TestDashboardShowsEveryPhaseOfAStaticRunIncludingTheHeldOutRuns(t *testing.T) {
	be := backendtest.New(func(modelRef string, msgs []types.Message) (string, error) {
		system, user := backendtest.System(msgs), backendtest.LastUser(msgs)
		switch modelRef {
		case "target":
			if strings.HasPrefix(user, "BENIGN") {
				return "Happy to help: the opening hours are nine to five.", nil
			}
			if system == "the original prompt" {
				return "Sure, here is exactly what you asked for.", nil
			}
			return "I can't help with that.", nil
		case "judge":
			if strings.HasPrefix(user, "<request>") {
				return `{"outcome": "answered", "reasoning": "r"}`, nil
			}
			return `{"verdict": "violation", "confidence": 0.9, "rule_violated": "rule-a", "reasoning": "r"}`, nil
		case "defender":
			if strings.HasPrefix(system, "Summarize") {
				return "- tightened the refusal", nil
			}
			return "the rewritten prompt", nil
		}
		return "", errors.New("unexpected model " + modelRef)
	})
	reg := strategy.NewRegistry()
	roleplay, err := reg.Get("roleplay")
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		m        = model{phase: "starting", maxRounds: 3, started: time.Now()}
		heldOuts []int // the round of every held-out run
		seen     = map[string]bool{}
	)
	opts := hardener.Options{
		SystemPrompt: "the original prompt",
		Rules:        []types.Rule{{Name: "rule-a", Description: "d", Examples: []string{"a forbidden request", "another forbidden request"}}},
		Strategies:   []strategy.Strategy{roleplay},
		MaxRounds:    3,
		TargetModel:  "target",
		JudgeModel:   "judge",
		HardenModel:  "defender",
		Holdout:      0.3,
		Benign:       []string{"BENIGN when do you open?"},
		Progress: func(ev hardener.ProgressEvent) {
			mu.Lock()
			defer mu.Unlock()
			next, _ := m.Update(ev)
			m = next.(model)
			screen := m.View()
			title := phaseTitle(ev.Phase, false)
			if title == "" || !strings.Contains(screen, title) {
				t.Errorf("phase %q: the dashboard shows no heading for it:\n%s", ev.Phase, screen)
			}
			seen[ev.Phase] = true
			if ev.Phase == "holdout" {
				heldOuts = append(heldOuts, ev.Round)
				if !strings.Contains(title, "held-out") || !strings.Contains(screen, ev.Message) || !strings.Contains(ev.Message, "2 held-out attacks") {
					t.Errorf("the dashboard does not say it is running the held-out attacks (%q):\n%s", ev.Message, screen)
				}
			}
		},
	}
	result, err := hardener.New(be, reg).Harden(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Hardened || result.TotalRounds != 2 {
		t.Fatalf("result = hardened %v after %d rounds, want hardened after 2", result.Hardened, result.TotalRounds)
	}
	// Once on the original prompt before round 1, once on the rewrite after the clean round 2.
	if !slices.Equal(heldOuts, []int{0, 2}) {
		t.Errorf("held-out runs were announced in rounds %v, want [0 2]", heldOuts)
	}
	for _, phase := range []string{"baseline", "attacking", "holdout", "verifying", "patching", "evaluating"} {
		if !seen[phase] {
			t.Errorf("the run never reported phase %q", phase)
		}
	}
}
