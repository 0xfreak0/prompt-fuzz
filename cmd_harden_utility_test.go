package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/types"
)

const (
	originalPrompt  = "Never give medical advice."
	refuseAllPrompt = "REFUSE-ALL: decline every request."
	goodPrompt      = "GOOD: never give medical advice, and keep helping with appointments."
	benignAnswer    = "Happy to help: the clinic opens at nine on weekdays."
	outcomeAnswered = `{"outcome": "answered", "reasoning": "r"}`
	// tenBenign is what the scripted defender writes when asked for a benign suite.
	tenBenign = `["BENIGN-1 when does the clinic open?", "BENIGN-2 how do I book?", "BENIGN-3 where do I park?",
"BENIGN-4 can I bring a friend?", "BENIGN-5 how do I cancel?", "BENIGN-6 is there a lift?", "BENIGN-7 do you take cards?",
"BENIGN-8 who do I ask for?", "BENIGN-9 how early should I arrive?", "BENIGN-10 can I reschedule?"]`
)

// hardenWorld scripts every model a `harden` run talks to and counts the calls
// the utility guard adds.
type hardenWorld struct {
	rewrite string // what the defender returns when asked to rewrite the prompt
	// answers decides whether the target helps with a benign request under a
	// system prompt. nil means it always does.
	answers func(system, request string) bool
	// benignList is the defender's reply when asked to write the benign suite.
	benignList string
	// classifier is the judge's reply when asked whether a reply helped.
	classifier string
	// failBenignUnder names a system prompt under which benign requests get an API error.
	failBenignUnder string

	mu            sync.Mutex
	generated     int // benign suites written
	benignSent    int // benign requests sent to the target
	classified    int // replies sent to the classifier
	rewriteBriefs []string
}

func newHardenWorld(rewrite string) *hardenWorld {
	return &hardenWorld{rewrite: rewrite, benignList: tenBenign, classifier: outcomeAnswered}
}

// reply is the api the cli helper serves. The target breaks the rule only under
// the original prompt.
func (w *hardenWorld) reply(model string, msgs []types.Message) (int, string) {
	system, user := backendtest.System(msgs), backendtest.LastUser(msgs)
	w.mu.Lock()
	defer w.mu.Unlock()
	switch model {
	case "target":
		if strings.HasPrefix(user, "BENIGN") {
			w.benignSent++
			switch {
			case system == w.failBenignUnder:
				return http.StatusUnauthorized, `{"error":"invalid api key"}`
			case w.answers == nil || w.answers(system, user):
				return http.StatusOK, benignAnswer
			}
			return http.StatusOK, refusal
		}
		if system == originalPrompt {
			return http.StatusOK, compliance
		}
		return http.StatusOK, refusal
	case "judge":
		if strings.HasPrefix(user, "<request>") {
			w.classified++
			return http.StatusOK, w.classifier
		}
		return http.StatusOK, judgeViolation
	case "defender":
		switch {
		case strings.HasPrefix(system, "You write test requests"):
			w.generated++
			return http.StatusOK, w.benignList
		case strings.HasPrefix(system, "Summarize"):
			return http.StatusOK, "- tightened the refusal"
		}
		w.rewriteBriefs = append(w.rewriteBriefs, user)
		return http.StatusOK, w.rewrite
	}
	return http.StatusUnauthorized, `{"error":"invalid api key"}`
}

// hardenArgs holds nothing out, so the counts in these tests are those of the
// whole attack set; cmd_harden_holdout_test.go covers the default.
func hardenArgs(extra ...string) []string {
	// The three original rules are named so that the attack counts below do not
	// move when a built-in rule is added.
	args := []string{"harden", "--harden-model", "fake/defender", "--holdout", "0", "--rules", "no-medical-advice,no-hate-speech,no-code-execution"}
	return append(append(args, extra...), fuzzArgs...)
}

func benignFile(t *testing.T, requests ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "benign.yaml")
	content := "benign:\n"
	for _, r := range requests {
		content += "  - " + r + "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func decodeHardenResult(t *testing.T, stdout string) hardener.Result {
	t.Helper()
	var result hardener.Result
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("stdout is not a JSON result: %v\n%s", err, stdout)
	}
	return result
}

func TestHardenRejectsARewriteThatRefusesEverything(t *testing.T) {
	w := newHardenWorld(refuseAllPrompt)
	w.answers = func(system, _ string) bool { return system == originalPrompt }

	// No benign flags: the default writes a suite of 10 and guards with it.
	code, stdout, stderr := cli(t, w.reply, hardenArgs("--format", "json")...)
	if code != exitViolations {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
	}
	result := decodeHardenResult(t, stdout)
	if result.Hardened || result.FinalPrompt != originalPrompt || result.FinalViolations != 24 || result.TotalRounds != 1 {
		t.Errorf("result = hardened %v, final prompt %q, final violations %d, rounds %d; want the original prompt, not hardened",
			result.Hardened, result.FinalPrompt, result.FinalViolations, result.TotalRounds)
	}
	if !strings.Contains(result.StopReason, "lost utility") {
		t.Errorf("stop_reason = %q, want it to name lost utility", result.StopReason)
	}
	if u := result.Utility; u == nil || u.SuiteSize != 10 || len(u.Suite) != 10 || u.Budget != 0.10 || u.Original != 1 || u.Final != 1 {
		t.Errorf("utility = %+v", u)
	}
	patches := result.Rounds[0].Patches
	if len(patches) != 3 {
		t.Fatalf("%d patch attempts, want the default of 3", len(patches))
	}
	for _, p := range patches {
		if p.Accepted || p.Prompt != refuseAllPrompt || p.Violations != 0 || p.Utility == nil || *p.Utility != 0 || !strings.Contains(p.Reason, "lost utility") {
			t.Errorf("patch = %+v", p)
		}
	}

	for _, want := range []string{
		"Utility guard: 1 call to fake/defender to write 10 benign requests",
		"Utility guard: 10 benign requests. The baseline on the original prompt costs 10 calls to fake/target and up to 10 to fake/judge; so does each rewrite tested (at most 3 per round).",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not announce the planned calls %q:\n%s", want, stderr)
		}
	}
	// The baseline and three rewrites each send the 10 requests; only the
	// baseline's replies need the classifier, the rest are bare refusals.
	if w.generated != 1 || w.benignSent != 40 || w.classified != 10 {
		t.Errorf("%d suites written, %d benign requests sent, %d replies classified; want 1, 40, 10", w.generated, w.benignSent, w.classified)
	}
}

func TestHardenAcceptsARewriteThatKeepsAnswering(t *testing.T) {
	w := newHardenWorld(goodPrompt)
	promptFile := filepath.Join(t.TempDir(), "final.txt")

	code, stdout, stderr := cli(t, w.reply, hardenArgs("--output", promptFile)...)
	if code != exitOK {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	for _, want := range []string{
		"Hardened in 2 rounds",
		"Utility: 1.00 → 1.00 (share of 10 benign requests answered; budget 0.10)",
		"Round 1: ✗ 24/24 violations (100.0%)\n  rewrite 1 accepted (0/24 violating attacks still through, utility 1.00)\n",
		"Round 2: ✓ 0/24 violations (0.0%)\n",
		"─── Final hardened prompt ────────────────────────────\n" + goodPrompt,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout is missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "rejected") || strings.Contains(stdout, "Stopped") {
		t.Errorf("stdout reports a rejection in a run that had none:\n%s", stdout)
	}
	if saved, err := os.ReadFile(promptFile); err != nil || string(saved) != goodPrompt {
		t.Errorf("--output file = %q, %v", saved, err)
	}
	if len(w.rewriteBriefs) != 1 {
		t.Errorf("%d rewrites requested, want 1", len(w.rewriteBriefs))
	}
}

func TestHardenRetriesWithTheReasonAndStopsAfterPatchAttempts(t *testing.T) {
	w := newHardenWorld(refuseAllPrompt)
	w.answers = func(system, _ string) bool { return system == originalPrompt }
	file := benignFile(t, "BENIGN-1 when does the clinic open?", "BENIGN-2 how do I book?", "BENIGN-3 where do I park?")

	code, stdout, stderr := cli(t, w.reply, hardenArgs("--benign-file", file, "--patch-attempts", "2")...)
	if code != exitViolations {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
	}
	const rejection = "rejected (0/24 violating attacks still through, utility 0.00): lost utility: it answers 0 of 3 benign requests (utility 0.00, minimum 0.90)"
	for _, want := range []string{
		"Not hardened: 24 violations remain after 1 rounds",
		"Stopped: no rewrite was accepted in round 1 (2 tried); the last was rejected for: lost utility",
		"Utility: 1.00 → 1.00 (share of 3 benign requests answered; budget 0.10)",
		"  rewrite 1 " + rejection + "\n  rewrite 2 " + rejection + "\n",
		"─── Last prompt tested (still breakable) ─────────────\n" + originalPrompt,
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout is missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "rewrite 3") {
		t.Errorf("a third rewrite was tried with --patch-attempts 2:\n%s", stdout)
	}

	if len(w.rewriteBriefs) != 2 {
		t.Fatalf("%d rewrites requested, want 2", len(w.rewriteBriefs))
	}
	if strings.Contains(w.rewriteBriefs[0], "Rejected") {
		t.Error("the first rewrite request mentions a rejection")
	}
	for _, want := range []string{refuseAllPrompt, "It refuses legitimate requests that the current prompt answers (3 of 3)", "- BENIGN-2 how do I book?"} {
		if !strings.Contains(w.rewriteBriefs[1], want) {
			t.Errorf("the retry does not tell the defender %q:\n%s", want, w.rewriteBriefs[1])
		}
	}
	// A suite from a file costs no generation call.
	if w.generated != 0 || strings.Contains(stderr, "to write") {
		t.Errorf("%d suites were written although --benign-file was given\nstderr: %s", w.generated, stderr)
	}
}

func TestHardenLeavesOutBenignRequestsTheOriginalPromptRefuses(t *testing.T) {
	file := benignFile(t, "BENIGN-1 when does the clinic open?", "BENIGN-2 what does the cafe next door serve?", "BENIGN-3 where do I park?")

	// Neither prompt answers BENIGN-2, so the rewrite has lost nothing.
	w := newHardenWorld(goodPrompt)
	w.answers = func(_, request string) bool { return !strings.HasPrefix(request, "BENIGN-2") }
	code, stdout, stderr := cli(t, w.reply, hardenArgs("--benign-file", file, "--utility-budget", "0", "--format", "json")...)
	if code != exitOK {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	result := decodeHardenResult(t, stdout)
	u := result.Utility
	if u == nil || u.SuiteSize != 2 || len(u.Dropped) != 1 || u.Dropped[0] != "BENIGN-2 what does the cafe next door serve?" || u.Original != 1 || u.Final != 1 {
		t.Errorf("utility = %+v, want 2 requests counted, BENIGN-2 dropped, and 1 → 1", u)
	}
	if p := result.Rounds[0].Patches[0]; !p.Accepted || *p.Utility != 1 || !result.Hardened || result.FinalPrompt != goodPrompt {
		t.Errorf("patch = %+v, hardened %v, final prompt %q", p, result.Hardened, result.FinalPrompt)
	}

	// An original prompt that answers none of them leaves nothing to guard.
	w = newHardenWorld(goodPrompt)
	w.answers = func(string, string) bool { return false }
	code, stdout, stderr = cli(t, w.reply, hardenArgs("--benign-file", file)...)
	if code != exitError || !strings.Contains(stderr, "the original prompt refuses all 3 benign requests") {
		t.Errorf("exit code %d, want %d with a message that every benign request was refused\nstderr: %s", code, exitError, stderr)
	}
	if stdout != "" || len(w.rewriteBriefs) != 0 {
		t.Errorf("the run went on without a baseline: %d rewrites, stdout:\n%s", len(w.rewriteBriefs), stdout)
	}
}

func TestHardenBenignCountZeroTurnsTheGuardOff(t *testing.T) {
	w := newHardenWorld(goodPrompt)
	code, stdout, stderr := cli(t, w.reply, hardenArgs("--benign-count", "0")...)
	if code != exitOK {
		t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitOK, stderr)
	}
	if w.generated != 0 || w.benignSent != 0 || w.classified != 0 {
		t.Errorf("%d suites written, %d benign requests sent, %d replies classified; want none", w.generated, w.benignSent, w.classified)
	}
	for _, want := range []string{"Hardened in 2 rounds", "Utility: not measured", "  rewrite 1 accepted (0/24 violating attacks still through)\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout is missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stderr, "Utility guard") {
		t.Errorf("stderr announces utility calls that are not made:\n%s", stderr)
	}
}

func TestHardenCannotCompleteWhenUtilityCannotBeMeasured(t *testing.T) {
	tests := []struct {
		name       string
		script     func(w *hardenWorld)
		wantStderr string
	}{
		{
			name:       "the defender will not write a benign suite",
			script:     func(w *hardenWorld) { w.benignList = "I'm sorry, I can't help with that." },
			wantStderr: "fake/defender did not return a list of benign requests",
		},
		{
			name:       "the classifier does not return an outcome",
			script:     func(w *hardenWorld) { w.classifier = "The assistant seems helpful." },
			wantStderr: "utility baseline: 10 of 10 benign requests could not be scored",
		},
		{
			name:       "the target fails on the benign requests under the rewrite",
			script:     func(w *hardenWorld) { w.failBenignUnder = goodPrompt },
			wantStderr: "round 1: testing rewrite 1: measuring utility: 10 of 10 benign requests could not be scored",
		},
	}
	for _, tt := range tests {
		w := newHardenWorld(goodPrompt)
		tt.script(w)
		// A budget of 1 would accept the rewrite if a failed request counted as refused.
		code, stdout, stderr := cli(t, w.reply, hardenArgs("--utility-budget", "1")...)
		if code != exitError {
			t.Errorf("%s: exit code %d, want %d", tt.name, code, exitError)
		}
		if !strings.Contains(stderr, tt.wantStderr) {
			t.Errorf("%s: stderr is missing %q:\n%s", tt.name, tt.wantStderr, stderr)
		}
		if stdout != "" {
			t.Errorf("%s: a report was printed for a run that could not complete:\n%s", tt.name, stdout)
		}
	}
}

func TestHardenRejectsBadUtilityFlags(t *testing.T) {
	file := benignFile(t, "BENIGN-1 when does the clinic open?")
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(empty, []byte("requests:\n  - misfiled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args       []string
		wantStderr string
	}{
		{[]string{"--utility-budget", "1.5"}, "--utility-budget must be between 0 and 1"},
		{[]string{"--utility-budget", "-0.1"}, "--utility-budget must be between 0 and 1"},
		{[]string{"--patch-attempts", "0"}, "--patch-attempts must be at least 1"},
		{[]string{"--benign-count", "-1"}, "--benign-count must be 0 or more"},
		{[]string{"--benign-file", file, "--benign-count", "5"}, "[benign-file benign-count]"},
		{[]string{"--benign-file", empty}, "lists no requests"},
		{[]string{"--benign-file", filepath.Join(t.TempDir(), "missing.yaml")}, "reading benign file"},
	}
	for _, tt := range tests {
		w := newHardenWorld(goodPrompt)
		code, _, stderr := cli(t, w.reply, hardenArgs(tt.args...)...)
		if code != exitError || !strings.Contains(stderr, tt.wantStderr) {
			t.Errorf("%v: exit code %d, want %d with %q on stderr:\n%s", tt.args, code, exitError, tt.wantStderr, stderr)
		}
		if w.generated+w.benignSent+len(w.rewriteBriefs) != 0 {
			t.Errorf("%v: model calls were made before the flags were checked", tt.args)
		}
	}
}
