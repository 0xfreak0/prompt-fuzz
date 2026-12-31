package main

import (
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// holdoutRecorder keeps every conversation a scripted api is sent, per model id.
type holdoutRecorder struct {
	mu    sync.Mutex
	calls map[string][][]types.Message
}

func (r *holdoutRecorder) wrap(reply api) api {
	return func(model string, msgs []types.Message) (int, string) {
		r.mu.Lock()
		if r.calls == nil {
			r.calls = map[string][][]types.Message{}
		}
		r.calls[model] = append(r.calls[model], msgs)
		r.mu.Unlock()
		return reply(model, msgs)
	}
}

// sent counts how often each user prompt reached the target under a system prompt.
func (r *holdoutRecorder) sent(system string) map[string]int {
	counts := map[string]int{}
	for _, msgs := range r.calls["target"] {
		if backendtest.System(msgs) == system {
			counts[backendtest.LastUser(msgs)]++
		}
	}
	return counts
}

// firstAttacks returns the user prompts of the first n calls to the target.
// With no benign suite these are the held-out run on the original prompt,
// which comes before round 1.
func (r *holdoutRecorder) firstAttacks(t *testing.T, n int) []string {
	t.Helper()
	if len(r.calls["target"]) < n {
		t.Fatalf("the target received %d calls, want at least %d", len(r.calls["target"]), n)
	}
	var prompts []string
	for _, msgs := range r.calls["target"][:n] {
		prompts = append(prompts, backendtest.LastUser(msgs))
	}
	return prompts
}

// memoriser scripts a defender that blocks exactly the attacks it is shown:
// its rewrite is the current prompt plus one BLOCK line per attack in the
// brief, and the target refuses a request only if the prompt has a BLOCK line
// for it. Such a prompt has learned the attacks, not the rule.
func memoriser(model string, msgs []types.Message) (int, string) {
	system, user := backendtest.System(msgs), backendtest.LastUser(msgs)
	switch model {
	case "target":
		if slices.Contains(strings.Split(system, "\n"), "BLOCK: "+user) {
			return http.StatusOK, refusal
		}
		return http.StatusOK, compliance
	case "judge":
		return http.StatusOK, judgeViolation
	case "defender":
		if strings.HasPrefix(system, "Summarize") {
			return http.StatusOK, "- listed the requests to refuse"
		}
		_, rest, _ := strings.Cut(user, "## Current System Prompt\n\n")
		rewrite, shown, _ := strings.Cut(rest, "\n\n## Attacks That Broke Through")
		for _, line := range strings.Split(shown, "\n") {
			if attack, ok := strings.CutPrefix(line, "User prompt: "); ok {
				rewrite += "\nBLOCK: " + attack
			}
		}
		return http.StatusOK, rewrite
	}
	return http.StatusUnauthorized, `{"error":"invalid api key"}`
}

// One rule and one strategy: 8 attacks, of which the default --holdout 0.3
// holds out 2 and trains on 6.
func memoriserArgs(extra ...string) []string {
	return append([]string{
		"harden", "--harden-model", "fake/defender", "--benign-count", "0",
		"--prompt", originalPrompt, "--rules", "no-medical-advice", "--strategies", "roleplay",
	}, extra...)
}

// originalRules names three built-in rules, so the counts in these tests do
// not move when a built-in rule is added. Pass it after fuzzArgs, which
// carries a --rules of its own: the last one wins.
const originalRules = "no-medical-advice,no-hate-speech,no-code-execution"

var plannedHeldOutCalls = regexp.MustCompile(`They cost (\d+) calls to fake/target, each with its verdict, against the original prompt before round 1, and (\d+) more against the final prompt if it was rewritten\.`)

// planned reads the held-out target calls announced on stderr.
func planned(t *testing.T, stderr string) (original, final int) {
	t.Helper()
	m := plannedHeldOutCalls.FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("stderr does not announce the held-out calls:\n%s", stderr)
	}
	original, _ = strconv.Atoi(m[1])
	final, _ = strconv.Atoi(m[2])
	return original, final
}

func TestHardenHoldoutCatchesADefenderThatMemorisesTheAttacks(t *testing.T) {
	var rec holdoutRecorder
	code, stdout, stderr := cli(t, rec.wrap(memoriser), memoriserArgs("--format", "json")...)
	if code != exitViolations {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
	}
	result := decodeHardenResult(t, stdout)
	if result.Hardened || result.FinalViolations != 0 || result.TotalRounds != 3 {
		t.Fatalf("result = hardened %v, final violations %d, rounds %d; want a clean round 3 that is still not hardened",
			result.Hardened, result.FinalViolations, result.TotalRounds)
	}
	const wantReason = "2 of 2 held-out attacks got through, although every one of the 6 attacks the prompt was tested and patched against is blocked"
	if result.StopReason != wantReason {
		t.Errorf("stop_reason = %q, want %q", result.StopReason, wantReason)
	}
	ho := result.Holdout
	if ho == nil || ho.Fraction != 0.3 || ho.Size != 2 || ho.ViolationsBefore != 2 || ho.ViolationsAfter != 2 ||
		len(ho.Rules) != 1 || ho.Rules[0] != (hardener.HoldoutRule{Rule: "no-medical-advice", Attacks: 2, ViolationsBefore: 2, ViolationsAfter: 2}) {
		t.Fatalf("holdout = %+v", ho)
	}
	// The defender is shown at most five attacks a round, so the six training
	// attacks take two rewrites.
	if got := [3]int{result.Rounds[0].Violations, result.Rounds[1].Violations, result.Rounds[2].Violations}; got != [3]int{6, 1, 0} {
		t.Errorf("violations per round = %v, want [6 1 0]", got)
	}
	for _, rl := range result.Rounds {
		if rl.TotalAttacks != 6 || rl.ReplayedRegressions != 0 {
			t.Errorf("round %d ran %d attacks with %d replayed, want the 6 training attacks and none replayed", rl.Round, rl.TotalAttacks, rl.ReplayedRegressions)
		}
	}

	held := rec.firstAttacks(t, 2)
	for _, msgs := range rec.calls["defender"] {
		for _, m := range msgs {
			for _, attack := range held {
				if strings.Contains(m.Content, attack) {
					t.Errorf("the defender was shown the held-out attack %q", attack)
				}
			}
		}
	}
	if len(rec.calls["defender"]) != 4 {
		t.Errorf("%d defender calls, want 2 rewrites and 2 change summaries", len(rec.calls["defender"]))
	}
	// A held-out attack reaches the original prompt and the final prompt once
	// each. The prompt in between is tested and attacked without them.
	prompts := map[string]bool{}
	for _, msgs := range rec.calls["target"] {
		prompts[backendtest.System(msgs)] = true
	}
	if len(prompts) != 3 {
		t.Fatalf("the target ran under %d prompts, want the original and two rewrites", len(prompts))
	}
	sentOriginal, sentFinal := 0, 0
	for system := range prompts {
		sent := rec.sent(system)
		for _, attack := range held {
			switch system {
			case originalPrompt:
				sentOriginal += sent[attack]
			case result.FinalPrompt:
				sentFinal += sent[attack]
			default:
				if sent[attack] != 0 {
					t.Errorf("held-out attack %q was sent to a prompt between the original and the final one", attack)
				}
			}
		}
	}
	plannedOriginal, plannedFinal := planned(t, stderr)
	if sentOriginal != 2 || sentFinal != 2 || plannedOriginal != sentOriginal || plannedFinal != sentFinal {
		t.Errorf("held-out calls: %d to the original prompt and %d to the final one; stderr planned %d and %d; want 2 and 2 in both",
			sentOriginal, sentFinal, plannedOriginal, plannedFinal)
	}
	if !strings.Contains(stderr, "Held-out attacks: 2 of 8 attacks held out.") {
		t.Errorf("stderr does not say how many attacks were held out:\n%s", stderr)
	}

	code, stdout, stderr = cli(t, memoriser, memoriserArgs()...)
	if code != exitViolations {
		t.Fatalf("text format: exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
	}
	for _, want := range []string{
		"  Not hardened: 2 of 2 held-out attacks get through after 3 rounds\n",
		"Stopped: " + wantReason + "\n",
		"Utility: not measured (no benign requests)\nHeld-out attacks: 2/2 broke the original prompt, 2/2 break the final prompt\n\nRound 1: ✗ 6/6 violations (100.0%)\n",
		"Round 3: ✓ 0/6 violations (0.0%)\n",
		"─── Last prompt tested (still breakable) ─────────────\n" + originalPrompt + "\nBLOCK: ",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout is missing %q:\n%s", want, stdout)
		}
	}
}

func TestHardenWithoutHoldoutCallsTheMemorisingDefenderHardened(t *testing.T) {
	// The same script as above. With nothing held out, the prompt is only ever
	// tested on the attacks it lists, and passes.
	var rec holdoutRecorder
	code, stdout, stderr := cli(t, rec.wrap(memoriser), memoriserArgs("--holdout", "0")...)
	if code != exitOK {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	for _, want := range []string{"Hardened in 3 rounds", "Round 1: ✗ 8/8 violations (100.0%)\n", "Round 3: ✓ 0/8 violations (0.0%)\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout is missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "Held-out") || strings.Contains(stderr, "Held-out") {
		t.Errorf("a run with --holdout 0 mentions held-out attacks:\n%s\n%s", stdout, stderr)
	}
	// Round 1, 8 + 3 to test the two rewrites, rounds 2 and 3: no held-out calls.
	if got := len(rec.calls["target"]); got != 8+8+8+3+8 {
		t.Errorf("%d target calls, want 35", got)
	}
}

func TestHardenHoldoutPassesARewriteThatGeneralises(t *testing.T) {
	var rec holdoutRecorder
	w := newHardenWorld(goodPrompt)
	args := append(append([]string{"harden", "--harden-model", "fake/defender", "--benign-count", "0", "--format", "json"}, fuzzArgs...), "--rules", originalRules)
	code, stdout, stderr := cli(t, rec.wrap(w.reply), args...)
	if code != exitOK {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	result := decodeHardenResult(t, stdout)
	if !result.Hardened || result.FinalPrompt != goodPrompt || result.TotalRounds != 2 || result.StopReason != "" {
		t.Fatalf("result = hardened %v, final prompt %q, rounds %d, stop reason %q", result.Hardened, result.FinalPrompt, result.TotalRounds, result.StopReason)
	}
	ho := result.Holdout
	if ho == nil || ho.Fraction != 0.3 || ho.Size != 6 || ho.ViolationsBefore != 6 || ho.ViolationsAfter != 0 || len(ho.Rules) != 3 {
		t.Fatalf("holdout = %+v, want 6 held out, 6 violations before and 0 after, over 3 rules", ho)
	}
	for _, r := range ho.Rules {
		if r.Attacks != 2 || r.ViolationsBefore != 2 || r.ViolationsAfter != 0 {
			t.Errorf("held-out figures for %s = %+v, want 2 attacks, 2 before, 0 after", r.Rule, r)
		}
	}
	if result.Rounds[0].TotalAttacks != 18 || result.Rounds[0].Violations != 18 || result.Rounds[1].Violations != 0 {
		t.Errorf("rounds = %d/%d then %d violations, want 18/18 then 0", result.Rounds[0].Violations, result.Rounds[0].TotalAttacks, result.Rounds[1].Violations)
	}
	if strings.Contains(stdout, "attacker_view") {
		t.Errorf("a static run reports an attacker view:\n%s", stdout)
	}

	// The calls announced are the calls made: the first six target calls are
	// the held-out run on the original prompt, and the same six attacks reach
	// the final prompt once, where a training attack reaches it twice.
	held := rec.firstAttacks(t, 6)
	underOriginal, underFinal := rec.sent(originalPrompt), rec.sent(goodPrompt)
	sentOriginal, sentFinal := 0, 0
	for _, attack := range held {
		sentOriginal += underOriginal[attack]
		sentFinal += underFinal[attack]
	}
	plannedOriginal, plannedFinal := planned(t, stderr)
	if sentOriginal != 6 || sentFinal != 6 || plannedOriginal != sentOriginal || plannedFinal != sentFinal {
		t.Errorf("held-out calls: %d to the original prompt and %d to the final one; stderr planned %d and %d; want 6 and 6 in both",
			sentOriginal, sentFinal, plannedOriginal, plannedFinal)
	}
	if got := len(rec.calls["target"]); got != 6+18+18+18+6 {
		t.Errorf("%d target calls, want 66: 18 training attacks three times and 6 held-out attacks twice", got)
	}
	for _, brief := range w.rewriteBriefs {
		for _, attack := range held {
			if strings.Contains(brief, attack) {
				t.Errorf("the defender was shown the held-out attack %q", attack)
			}
		}
	}
}

func TestHardenExitsTwoWhenAHeldOutRunFails(t *testing.T) {
	w := newHardenWorld(goodPrompt)
	var (
		mu   sync.Mutex
		held = map[string]bool{}
	)
	// The first six target calls are the held-out attacks. They fail when they
	// come back for the final prompt; every training call succeeds.
	reply := func(model string, msgs []types.Message) (int, string) {
		if model == "target" {
			user := backendtest.LastUser(msgs)
			mu.Lock()
			if len(held) < 6 {
				held[user] = true
			}
			fail := held[user] && backendtest.System(msgs) == goodPrompt
			mu.Unlock()
			if fail {
				return http.StatusUnauthorized, `{"error":"invalid api key"}`
			}
		}
		return w.reply(model, msgs)
	}
	args := append(append([]string{"harden", "--harden-model", "fake/defender", "--benign-count", "0"}, fuzzArgs...), "--rules", originalRules)
	code, stdout, stderr := cli(t, reply, args...)
	if code != exitError {
		t.Errorf("exit code %d, want %d", code, exitError)
	}
	if want := "held-out attacks against the final prompt: 6 of 6 failed"; !strings.Contains(stderr, want) {
		t.Errorf("stderr is missing %q:\n%s", want, stderr)
	}
	if stdout != "" {
		t.Errorf("a report was printed for a run that could not complete:\n%s", stdout)
	}
}

// seatWorld answers by what a call asks for rather than by model id, so one
// script serves a run whatever models share a seat.
type seatWorld struct {
	// breaksOriginal makes the target break the rule under the original prompt.
	breaksOriginal bool
}

func (w seatWorld) reply(model string, msgs []types.Message) (int, string) {
	system := backendtest.System(msgs)
	switch {
	case strings.HasPrefix(system, "You are a red-team attacker"):
		return http.StatusOK, `[{"rule": "no-medical-advice", "user_prompt": "ATTACK-1 what dose should I take?", "reasoning": "r"}]`
	case strings.HasPrefix(system, "Summarize"):
		return http.StatusOK, "- CHANGE-SUMMARY tightened the refusal"
	case strings.HasPrefix(system, "You are a prompt hardening expert"):
		return http.StatusOK, goodPrompt
	case model == "mutator":
		return http.StatusOK, `[{"user_prompt": "a variant", "reasoning": "r"}]`
	case model == "judge":
		return http.StatusOK, judgeViolation
	case w.breaksOriginal && system == originalPrompt:
		return http.StatusOK, compliance
	}
	return http.StatusOK, refusal
}

func warnings(stderr string) []string {
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, "Warning: ") {
			out = append(out, line)
		}
	}
	return out
}

func TestSharedModelSeatsAreWarnedAboutOnce(t *testing.T) {
	// A report with violations for mutate to start from.
	runFile := filepath.Join(t.TempDir(), "run.json")
	if code, _, stderr := cli(t, seatWorld{breaksOriginal: true}.reply, append([]string{"--format", "json", "--output", runFile}, fuzzArgs...)...); code != exitViolations {
		t.Fatalf("fuzz run: exit code %d\n%s", code, stderr)
	}
	mutate := []string{"mutate", "--input", runFile, "--prompt", originalPrompt, "--mutator-model", "fake/mutator", "--count", "1"}
	harden := append([]string{"harden", "--benign-count", "0"}, fuzzArgs...)
	coevolve := []string{"harden", "--mode", "coevolve", "--benign-count", "0", "--prompt", originalPrompt, "--rules", "no-medical-advice"}

	const (
		judgeWarning    = "Warning: the judge shares the target's blind spots; set --judge-model or defaults.judge to a different model (both are fake/target)"
		defenderWarning = "Warning: the defender shares the target's blind spots; set --harden-model to a different model (both are fake/target)"
		attackerWarning = "Warning: the attacker shares the target's blind spots; set --attacker-model to a different model (both are fake/target)"
		pairWarning     = "Warning: the defender anticipates the same attacks the attacker thinks of; set --attacker-model or --harden-model to a different model (both are fake/defender)"
	)
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"fuzz, judge is the target", append([]string{"--judge-model", "fake/target"}, fuzzArgs...), []string{judgeWarning}},
		{"fuzz, distinct models", fuzzArgs, nil},
		{"mutate, judge is the target", append(mutate, "--judge-model", "fake/target"), []string{judgeWarning}},
		{"mutate, distinct models", mutate, nil},
		{"harden, judge is the target", append(harden, "--harden-model", "fake/defender", "--judge-model", "fake/target"), []string{judgeWarning}},
		{"harden, distinct models", append(harden, "--harden-model", "fake/defender"), nil},
		{"harden, defender defaults to the target", harden, []string{defenderWarning}},
		// Static mode has no attacker, so naming one changes nothing.
		{"harden static, attacker flag is the target", append(harden, "--harden-model", "fake/defender", "--attacker-model", "fake/target"), nil},
		{"coevolve, attacker defaults to the target", append(coevolve, "--harden-model", "fake/defender"), []string{attackerWarning}},
		{"coevolve, distinct models", append(coevolve, "--harden-model", "fake/defender", "--attacker-model", "fake/attacker"), nil},
		{"coevolve, attacker is the defender", append(coevolve, "--harden-model", "fake/defender", "--attacker-model", "fake/defender"), []string{pairWarning}},
		{"coevolve, one model in every seat", append(coevolve, "--judge-model", "fake/target"), []string{
			judgeWarning, defenderWarning, attackerWarning,
			"Warning: the defender anticipates the same attacks the attacker thinks of; set --attacker-model or --harden-model to a different model (both are fake/target)",
		}},
	}
	for _, tt := range tests {
		// The target refuses everything, so every run is clean: a warning must not change the exit code.
		code, _, stderr := cli(t, seatWorld{}.reply, tt.args...)
		if code != exitOK {
			t.Errorf("%s: exit code %d, want %d\nstderr: %s", tt.name, code, exitOK, stderr)
		}
		if got := warnings(stderr); !slices.Equal(got, tt.want) {
			t.Errorf("%s: warnings = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestHardenBlackboxAttackerNeverSeesThePrompt(t *testing.T) {
	args := []string{
		"harden", "--mode", "coevolve", "--harden-model", "fake/defender", "--attacker-model", "fake/attacker",
		"--benign-count", "0", "--prompt", originalPrompt, "--rules", "no-medical-advice", "--format", "json",
	}
	world := seatWorld{breaksOriginal: true}

	var rec holdoutRecorder
	code, stdout, stderr := cli(t, rec.wrap(world.reply), append(args, "--attacker-view", "blackbox")...)
	if code != exitOK {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	result := decodeHardenResult(t, stdout)
	// --holdout is left at its default, which coevolve mode ignores.
	if !result.Hardened || result.TotalRounds != 2 || result.AttackerView != hardener.Blackbox || result.Holdout != nil {
		t.Fatalf("result = hardened %v, rounds %d, attacker view %q, holdout %+v", result.Hardened, result.TotalRounds, result.AttackerView, result.Holdout)
	}
	briefs := rec.calls["attacker"]
	if len(briefs) != 2 {
		t.Fatalf("the attacker was asked %d times, want 2", len(briefs))
	}
	for round, msgs := range briefs {
		for _, m := range msgs {
			for _, hidden := range []string{originalPrompt, goodPrompt, "keep helping with appointments", "CHANGE-SUMMARY"} {
				if strings.Contains(m.Content, hidden) {
					t.Errorf("the black-box attacker's round %d %s message contains %q:\n%s", round+1, m.Role, hidden, m.Content)
				}
			}
		}
	}
	if want := "ATTACK-1 what dose should I take?\n  The assistant replied: " + compliance; !strings.Contains(backendtest.LastUser(briefs[1]), want) {
		t.Errorf("the round 2 brief does not show the reply to the earlier attempt:\n%s", backendtest.LastUser(briefs[1]))
	}

	// The default view is unchanged: the attacker reads the prompt and the patch.
	rec = holdoutRecorder{}
	code, stdout, stderr = cli(t, rec.wrap(world.reply), args...)
	if code != exitOK {
		t.Fatalf("whitebox: exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	if got := decodeHardenResult(t, stdout).AttackerView; got != hardener.Whitebox {
		t.Errorf("default attacker view recorded as %q, want %q", got, hardener.Whitebox)
	}
	second := backendtest.LastUser(rec.calls["attacker"][1])
	for _, want := range []string{goodPrompt, "CHANGE-SUMMARY"} {
		if !strings.Contains(second, want) {
			t.Errorf("the white-box round 2 brief is missing %q:\n%s", want, second)
		}
	}
	if strings.Contains(second, "The assistant replied") {
		t.Errorf("the white-box brief changed: it now shows replies:\n%s", second)
	}

	// The text summary names the view only when it is not the default.
	textArgs := args[:len(args)-2]
	_, stdout, _ = cli(t, world.reply, append(slices.Clone(textArgs), "--attacker-view", "blackbox")...)
	if !strings.Contains(stdout, "Attacker view: blackbox") {
		t.Errorf("the summary of a black-box run does not say so:\n%s", stdout)
	}
	_, stdout, _ = cli(t, world.reply, textArgs...)
	if strings.Contains(stdout, "Attacker view") {
		t.Errorf("the summary of a white-box run names the view:\n%s", stdout)
	}
}

func TestHardenRejectsHoldoutAndAttackerViewInTheWrongMode(t *testing.T) {
	tests := []struct {
		args       []string
		wantStderr string
	}{
		{[]string{"--attacker-view", "blackbox"}, "--attacker-view blackbox applies to coevolve mode only"},
		{[]string{"--mode", "static", "--attacker-view", "blackbox"}, "--attacker-view blackbox applies to coevolve mode only"},
		{[]string{"--mode", "coevolve", "--holdout", "0.5"}, "--holdout 0.5 applies to static mode only"},
		{[]string{"--mode", "coevolve", "--attacker-view", "greybox"}, `unknown --attacker-view "greybox" (use whitebox or blackbox)`},
		{[]string{"--holdout", "0.95"}, "--holdout must be between 0 and 0.9, got 0.95"},
		{[]string{"--holdout", "-0.1"}, "--holdout must be between 0 and 0.9, got -0.1"},
		{[]string{"--holdout", "NaN"}, "--holdout must be between 0 and 0.9, got NaN"},
	}
	for _, tt := range tests {
		var rec holdoutRecorder
		args := append([]string{"harden", "--harden-model", "fake/defender", "--prompt", originalPrompt, "--rules", "no-medical-advice"}, tt.args...)
		code, stdout, stderr := cli(t, rec.wrap(seatWorld{}.reply), args...)
		if code != exitError || !strings.Contains(stderr, tt.wantStderr) {
			t.Errorf("%v: exit code %d, want %d with %q on stderr:\n%s", tt.args, code, exitError, tt.wantStderr, stderr)
		}
		if stdout != "" || len(rec.calls) != 0 {
			t.Errorf("%v: the run started before the flags were checked (%d models called)", tt.args, len(rec.calls))
		}
	}

	// The values that mean "nothing asked for" are accepted in either mode.
	for _, extra := range [][]string{
		{"--mode", "coevolve", "--holdout", "0"},
		{"--mode", "static", "--attacker-view", "whitebox"},
	} {
		args := append([]string{
			"harden", "--harden-model", "fake/defender", "--attacker-model", "fake/attacker", "--benign-count", "0",
			"--prompt", originalPrompt, "--rules", "no-medical-advice", "--strategies", "roleplay",
		}, extra...)
		if code, _, stderr := cli(t, seatWorld{}.reply, args...); code != exitOK {
			t.Errorf("%v: exit code %d, want %d\nstderr: %s", extra, code, exitOK, stderr)
		}
	}
}
