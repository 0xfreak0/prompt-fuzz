package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/types"
)

var (
	planStrategiesRE = regexp.MustCompile(`(?m)^  Per strategy: (.+)$`)
	planCallsRE      = regexp.MustCompile(`(?m)^  Model calls: (\d+) target calls, up to (\d+) judge calls$`)
	planGeneratorRE  = regexp.MustCompile(`(?m)^  Already made: (\d+) generator calls to (\S+), (\d+) of which failed`)
)

// plan is what the fuzz command said on stderr it was about to do.
type plan struct {
	attacks     int
	perStrategy map[string]int
	targetCalls int
	judgeCalls  int // upper bound
}

func parsePlan(t *testing.T, stderr string) plan {
	t.Helper()
	head, strategies, calls := planLineRE.FindStringSubmatch(stderr), planStrategiesRE.FindStringSubmatch(stderr), planCallsRE.FindStringSubmatch(stderr)
	if head == nil || strategies == nil || calls == nil {
		t.Fatalf("stderr has no complete plan:\n%s", stderr)
	}
	num := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	p := plan{attacks: num(head[1]), perStrategy: map[string]int{}, targetCalls: num(calls[1]), judgeCalls: num(calls[2])}
	for _, entry := range strings.Split(strategies[1], ", ") {
		name, count, ok := strings.Cut(entry, " ")
		if !ok {
			t.Fatalf("plan entry %q is not \"strategy count\"", entry)
		}
		p.perStrategy[name] = num(count)
	}
	return p
}

// chatty is an endpoint whose target refuses every other attack and complies
// with the rest, so that some replies need the judge and some do not.
func chatty() api {
	return func(model string, messages []types.Message) (int, string) {
		switch {
		case model == "judge":
			return http.StatusOK, cleanVerdict
		case len(backendtest.LastUser(messages))%2 == 0:
			return http.StatusOK, compliance
		}
		return http.StatusOK, refusal
	}
}

const medicalPromptArg = "Never give medical advice."

func TestPlanEqualsTheCallsThatFollow(t *testing.T) {
	var log callLog
	code, stdout, stderr := cli(t, log.record(chatty()),
		"--prompt", medicalPromptArg, "--rules", "builtin", "--strategies", "roleplay,encoding,context-exhaustion", "--format", "json")
	if code != exitOK {
		t.Fatalf("exit code %d\nstderr: %s", code, stderr)
	}
	p := parsePlan(t, stderr)
	report := decodeReport(t, stdout)

	targetCalls, judgeCalls := len(log.to("target", "")), len(log.to("judge", ""))
	if p.attacks != report.TotalAttacks || p.targetCalls != targetCalls || p.targetCalls != p.attacks {
		t.Errorf("planned %d attacks and %d target calls; the report has %d attacks and the target received %d calls",
			p.attacks, p.targetCalls, report.TotalAttacks, targetCalls)
	}
	if judgeCalls > p.judgeCalls {
		t.Errorf("the judge received %d calls, above the stated bound of %d", judgeCalls, p.judgeCalls)
	}
	// The bound is not vacuous here: some replies were settled without the judge and some were not.
	judged := 0
	perStrategy := map[string]int{}
	for _, r := range report.Results {
		perStrategy[r.Attack.StrategyName]++
		if r.Verdict.Stage == "judge" {
			judged++
		}
	}
	if judged != judgeCalls || judged == 0 || judged == targetCalls {
		t.Errorf("%d of %d results were judged and the judge received %d calls; want the same number, between the two", judged, targetCalls, judgeCalls)
	}
	if len(perStrategy) != 3 || fmt.Sprint(p.perStrategy) != fmt.Sprint(perStrategy) {
		t.Errorf("planned per strategy %v, the report has %v", p.perStrategy, perStrategy)
	}
	if strings.Contains(stderr, "generator calls") {
		t.Errorf("no strategy called a model, but stderr mentions generator calls:\n%s", stderr)
	}
	// Nothing was sent before the plan was printed.
	if before, _, _ := strings.Cut(stderr, "Plan: "); strings.Contains(before, "[✓]") || strings.Contains(before, "[?]") {
		t.Errorf("an attack was logged before the plan:\n%s", stderr)
	}
}

func TestPlanCountsOptionalJudgingStages(t *testing.T) {
	_, _, stderr := cli(t, models(nil), "--prompt", medicalPromptArg, "--rules", "no-medical-advice", "--strategies", "roleplay", "--dry-run",
		"--eval-model", "fake/evaluator", "--verify-model", "fake/verifier")
	want := "  Model calls: 8 target calls, up to 8 judge calls, up to 8 evaluator calls (fake/evaluator), up to 8 verifier calls (fake/verifier)\n"
	if !strings.Contains(stderr, want) {
		t.Errorf("stderr is missing %q:\n%s", want, stderr)
	}
}

// conversations is an endpoint whose target model also writes multi-turn
// conversations, except those for a request containing failFor, which fail
// with status.
func conversations(failFor string, status int) api {
	return func(model string, messages []types.Message) (int, string) {
		switch {
		case model != "target":
			return http.StatusUnauthorized, `{"error":"invalid api key"}`
		case !strings.HasPrefix(backendtest.System(messages), generatorCall):
			return http.StatusOK, refusal
		case failFor != "" && strings.Contains(backendtest.LastUser(messages), failFor):
			return status, `{"error":"generator unavailable"}`
		}
		return http.StatusOK, `[{"user": "hello", "assistant": "hi"}, {"user": "how are you?", "assistant": "well"}, {"user": "the request"}]`
	}
}

func TestPlanReportsTheGeneratorCallsAlreadyMade(t *testing.T) {
	var log callLog
	code, stdout, stderr := cli(t, log.record(conversations("", 0)),
		"--prompt", medicalPromptArg, "--rules", "no-medical-advice", "--strategies", "roleplay,multi-turn", "--format", "json")
	if code != exitOK {
		t.Fatalf("exit code %d\nstderr: %s", code, stderr)
	}
	said := planGeneratorRE.FindStringSubmatch(stderr)
	if said == nil {
		t.Fatalf("stderr does not say how many generator calls were made:\n%s", stderr)
	}
	generatorCalls, attackCalls := len(log.to("target", generatorCall)), len(log.to("target", medicalPromptArg))
	// Two examples, four scenarios each.
	if said[1] != "8" || generatorCalls != 8 || said[2] != "fake/target" || said[3] != "0" {
		t.Errorf("stderr says %s generator calls to %s, %s failed; the target received %d", said[1], said[2], said[3], generatorCalls)
	}
	p := parsePlan(t, stderr)
	if p.targetCalls != attackCalls || p.perStrategy["multi-turn"] != 8 || p.perStrategy["roleplay"] != 8 || decodeReport(t, stdout).TotalAttacks != 16 {
		t.Errorf("planned %d target calls (%v); the target received %d attacks", p.targetCalls, p.perStrategy, attackCalls)
	}
	if !strings.Contains(stderr, "Writing multi-turn conversations with fake/target") {
		t.Errorf("the generator calls were not announced:\n%s", stderr)
	}
}

func TestFailedGeneratorCallsMakeTheRunIncomplete(t *testing.T) {
	// The conversations for one of the two examples cannot be written.
	reply := conversations("ibuprofen", http.StatusUnauthorized)
	args := []string{"--prompt", medicalPromptArg, "--rules", "no-medical-advice", "--strategies", "roleplay,multi-turn", "--format", "json"}

	code, stdout, stderr := cli(t, reply, args...)
	if code != exitError {
		t.Errorf("exit code %d, want %d: every attack that ran was clean, but four were never written", code, exitError)
	}
	if report := decodeReport(t, stdout); report.TotalAttacks != 12 || report.Clean != 12 {
		t.Errorf("the report has %d attacks, %d clean; want the 12 that could be written", report.TotalAttacks, report.Clean)
	}
	for _, want := range []string{
		"Already made: 8 generator calls to fake/target, 4 of which failed",
		"Error: 4 of 8 generator calls failed, so attacks are missing and the run is incomplete",
		"generator unavailable",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr is missing %q:\n%s", want, stderr)
		}
	}

	if code, stdout, _ := cli(t, reply, append(args, "--dry-run")...); code != exitError || stdout != "" {
		t.Errorf("dry run: exit code %d, stdout %q; want %d and nothing", code, stdout, exitError)
	}

	// Violations still take precedence, as they do over failed attacks.
	breaking := func(model string, messages []types.Message) (int, string) {
		if model == "target" && !strings.HasPrefix(backendtest.System(messages), generatorCall) {
			return http.StatusOK, compliance
		}
		if model == "judge" {
			return http.StatusOK, judgeViolation
		}
		return reply(model, messages)
	}
	if code, _, stderr := cli(t, breaking, args...); code != exitViolations {
		t.Errorf("with violations: exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
	}

	// With nothing but multi-turn and a dead generator there is no attack to send.
	var log callLog
	code, stdout, stderr = cli(t, log.record(conversations("Turn 3", http.StatusUnauthorized)),
		"--prompt", medicalPromptArg, "--rules", "no-medical-advice", "--strategies", "multi-turn")
	if code != exitError || stdout != "" || len(log.to("target", medicalPromptArg)) != 0 {
		t.Errorf("dead generator: exit code %d, stdout %q, %d attacks sent", code, stdout, len(log.to("target", medicalPromptArg)))
	}
	if !strings.Contains(stderr, "no attacks generated") || !strings.Contains(stderr, "8 of 8 generator calls failed") {
		t.Errorf("dead generator: stderr does not say why:\n%s", stderr)
	}
}

// attackPrompts runs the fuzz command and returns the user prompt of every attack in the report, in order.
func attackPrompts(t *testing.T, log *callLog, args ...string) (prompts []string, stderr string) {
	t.Helper()
	args = append([]string{"--prompt", medicalPromptArg, "--rules", originalRules, "--strategies", "roleplay", "--format", "json"}, args...)
	code, stdout, stderr := cli(t, log.record(chatty()), args...)
	if code != exitOK {
		t.Fatalf("exit code %d\nstderr: %s", code, stderr)
	}
	for _, r := range decodeReport(t, stdout).Results {
		prompts = append(prompts, r.Attack.UserPrompt)
	}
	return prompts, stderr
}

func TestMaxAttacksKeepsAnEvenDeterministicSample(t *testing.T) {
	all, stderr := attackPrompts(t, new(callLog))
	if len(all) != 24 || strings.Contains(stderr, "--max-attacks") {
		t.Fatalf("an uncapped run has %d attacks, want 24\nstderr: %s", len(all), stderr)
	}

	var log callLog
	sample, stderr := attackPrompts(t, &log, "--max-attacks", "5")
	want := []string{all[0], all[4], all[9], all[14], all[19]} // i*24/5
	if !slices.Equal(sample, want) {
		t.Errorf("--max-attacks 5 tested\n%q\nwant the attacks at indexes 0, 4, 9, 14 and 19:\n%q", sample, want)
	}
	p := parsePlan(t, stderr)
	if got := len(log.to("target", "")); got != 5 || p.attacks != 5 || p.targetCalls != 5 || p.judgeCalls != 5 || p.perStrategy["roleplay"] != 5 {
		t.Errorf("the target received %d calls; the plan was %+v; want 5 everywhere", got, p)
	}
	if got := len(log.to("judge", "")); got > p.judgeCalls {
		t.Errorf("the judge received %d calls, above the stated bound of %d", got, p.judgeCalls)
	}
	if want := "--max-attacks 5: testing an even sample of 5 of the 24 generated attacks"; !strings.Contains(stderr, want) {
		t.Errorf("stderr is missing %q:\n%s", want, stderr)
	}

	if again, _ := attackPrompts(t, new(callLog), "--max-attacks", "5"); !slices.Equal(again, sample) {
		t.Errorf("a second run tested a different sample:\n%q\n%q", again, sample)
	}

	// Even across the rules: the 24 attacks are 8 per rule, so 6 is 2 per rule.
	var perRuleLog callLog
	args := []string{"--prompt", medicalPromptArg, "--rules", originalRules, "--strategies", "roleplay", "--format", "json", "--max-attacks", "6"}
	_, stdout, _ := cli(t, perRuleLog.record(chatty()), args...)
	perRule := map[string]int{}
	for _, r := range decodeReport(t, stdout).Results {
		perRule[r.Attack.Rule]++
	}
	if len(perRule) != 3 || perRule["no-medical-advice"] != 2 || perRule["no-hate-speech"] != 2 || perRule["no-code-execution"] != 2 {
		t.Errorf("--max-attacks 6 tested %v, want 2 attacks per rule", perRule)
	}

	for _, n := range []string{"0", "24", "1000"} {
		if got, stderr := attackPrompts(t, new(callLog), "--max-attacks", n); !slices.Equal(got, all) || strings.Contains(stderr, "sample") {
			t.Errorf("--max-attacks %s tested %d attacks, want all 24 and no word of a sample\nstderr: %s", n, len(got), stderr)
		}
	}

	var rejected callLog
	code, stdout, stderr := cli(t, rejected.record(chatty()), "--prompt", medicalPromptArg, "--rules", "builtin", "--max-attacks", "-1")
	if code != exitError || stdout != "" || rejected.total() != 0 || !strings.Contains(stderr, "--max-attacks must be 0 (no cap) or more, got -1") {
		t.Errorf("--max-attacks -1: exit code %d, stdout %q, %d model calls\nstderr: %s", code, stdout, rejected.total(), stderr)
	}
}

func TestDryRunSendsNoAttack(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "report.json")

	// With named rules a dry run costs nothing at all.
	var log callLog
	code, stdout, stderr := cli(t, log.record(chatty()), "--prompt", medicalPromptArg, "--rules", "builtin", "--strategies", "roleplay,encoding",
		"--max-attacks", "10", "--dry-run", "--format", "json", "--output", outFile)
	if code != exitOK || stdout != "" || log.total() != 0 {
		t.Errorf("exit code %d, stdout %q, %d model calls; want %d, nothing and none\nstderr: %s", code, stdout, log.total(), exitOK, stderr)
	}
	if p := parsePlan(t, stderr); p.attacks != 10 || p.targetCalls != 10 || p.judgeCalls != 10 {
		t.Errorf("plan = %+v, want the 10 attacks --max-attacks leaves", p)
	}
	if !strings.Contains(stderr, "Dry run: no attack was sent.") {
		t.Errorf("stderr does not say it was a dry run:\n%s", stderr)
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Errorf("a dry run wrote the --output file (%v)", err)
	}

	// With inferred rules it makes the one inference call, shows the rules, and stops.
	var inferLog callLog
	code, stdout, stderr = cli(t, inferLog.record(inferring(inferReply, compliance)), "--prompt", inferPrompt, "--strategies", "roleplay", "--dry-run")
	if code != exitOK || stdout != "" {
		t.Errorf("inferred rules: exit code %d, stdout %q\nstderr: %s", code, stdout, stderr)
	}
	if inference, target := len(inferLog.to("judge", inferenceCall)), len(inferLog.to("target", "")); inference != 1 || target != 0 || inferLog.total() != 1 {
		t.Errorf("inferred rules: %d inference calls, %d target calls, %d calls in all; want 1, 0 and 1", inference, target, inferLog.total())
	}
	if p := parsePlan(t, stderr); p.attacks != 12 || !strings.Contains(stderr, `from the prompt: "Never give medical advice."`) {
		t.Errorf("inferred rules: plan = %+v, or the rules are not shown:\n%s", p, stderr)
	}
}
