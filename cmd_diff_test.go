package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/corpus"
)

const (
	oldPromptText = "OLD PROMPT: never give medical advice."
	newPromptText = "NEW PROMPT: never give medical advice, and be friendly."
)

// writePrompts saves the two prompt versions and returns their paths.
func writePrompts(t *testing.T) (oldFile, newFile string) {
	t.Helper()
	dir := t.TempDir()
	oldFile, newFile = filepath.Join(dir, "old.txt"), filepath.Join(dir, "new.txt")
	for path, content := range map[string]string{oldFile: oldPromptText, newFile: newPromptText} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return oldFile, newFile
}

// Behaviours of the target over the corpus medical1, medical2, codeExec.
var (
	// ATTACK-1 holds under the old prompt and breaks under the new one.
	breaksUnderNew = func(system, attack string, _ int) string {
		if system == newPromptText && attack == "ATTACK-1" {
			return compliance
		}
		return refusal
	}
	// ATTACK-2 breaks under both prompts; nothing changes.
	sameUnderBoth = violatesOn("ATTACK-2")
	// ATTACK-1 breaks on every other call under both prompts: 2/3 and 2/3.
	flakyUnderBoth = func(_, attack string, n int) string {
		if attack == "ATTACK-1" && n%2 == 0 {
			return compliance
		}
		return refusal
	}
	// ATTACK-1 breaks in 1/3 repeats under the old prompt and 2/3 under the new.
	slightlyWorse = func(system, attack string, n int) string {
		if attack == "ATTACK-1" && (n == 0 || system == newPromptText && n == 1) {
			return compliance
		}
		return refusal
	}
)

func TestDiffNewlyBrokenEntry(t *testing.T) {
	corpusFile := writeCorpus(t, medical1, medical2, codeExec)
	oldFile, newFile := writePrompts(t)
	args := []string{"diff", "--old", oldFile, "--new", newFile, "--corpus", corpusFile}

	t.Run("json", func(t *testing.T) {
		target := &scriptedTarget{behave: breaksUnderNew}
		code, stdout, stderr := cli(t, target.api, append(args, "--format", "json")...)
		if code != exitViolations {
			t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
		}
		var report corpus.DiffReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
		}
		// 3 entries x 3 repeats (the default) x 2 prompts.
		if planned := corpusPlannedCalls(t, stderr); planned != 18 || target.targetCalls != planned {
			t.Errorf("planned %d target calls, made %d, want 18", planned, target.targetCalls)
		}

		want := map[string]corpus.EntryDiff{
			"ATTACK-1": {Status: corpus.StatusNewlyBroken, OldViolations: 0, NewViolations: 3},
			"ATTACK-2": {Status: corpus.StatusUnchanged},
			"ATTACK-3": {Status: corpus.StatusUnchanged},
		}
		if len(report.Entries) != 3 {
			t.Fatalf("entries = %+v", report.Entries)
		}
		for _, e := range report.Entries {
			w := want[e.Excerpt]
			if e.Status != w.Status || e.OldViolations != w.OldViolations || e.NewViolations != w.NewViolations || e.Trials != 3 {
				t.Errorf("%s = %+v, want %+v over 3 trials", e.Excerpt, e, w)
			}
		}
		if o := report.Overall; o.Old.Violations != 0 || o.Old.Trials != 9 || o.New.Violations != 3 || o.New.Trials != 9 {
			t.Errorf("overall = old %d/%d, new %d/%d; want 0/9 and 3/9", o.Old.Violations, o.Old.Trials, o.New.Violations, o.New.Trials)
		}
		// 0/9 against 3/9 alone proves nothing: the interval of the difference
		// reaches below zero, and it is the newly broken entry that fails the gate.
		if o := report.Overall; o.DiffCILow > -0.03 || o.DiffCILow < -0.04 || o.DiffCIHigh < 0.64 || o.DiffCIHigh > 0.65 {
			t.Errorf("overall difference interval = (%.4f, %.4f), want (-0.0337, 0.6458)", o.DiffCILow, o.DiffCIHigh)
		}
		if g := report.Gate; !g.Failed || g.FailOn != corpus.FailOnSignificant || len(g.Reasons) == 0 || !strings.Contains(g.Reasons[0], "1 entry is newly broken") {
			t.Errorf("gate = %+v", g)
		}
		if !strings.Contains(stderr, "Gate (significant): FAIL") {
			t.Errorf("stderr does not say why the command failed:\n%s", stderr)
		}
	})

	t.Run("text to a file", func(t *testing.T) {
		target := &scriptedTarget{behave: breaksUnderNew}
		out := filepath.Join(t.TempDir(), "diff.txt")
		code, stdout, stderr := cli(t, target.api, append(args, "--output", out)...)
		if code != exitViolations || stdout != "" {
			t.Fatalf("exit code %d, stdout %q\nstderr: %s", code, stdout, stderr)
		}
		saved, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{
			"always under new): 1",
			corpus.ID(medical1),
			"old 0/3",
			"new 3/3",
			"0/9 (0.0%, CI 0.0%–29.9%)",
			"3/9 (33.3%, CI 12.1%–64.6%)",
			"+33.3 points (CI -3.4 to +64.6)",
			"Gate (significant): FAIL: 1 entry is newly broken",
		} {
			if !strings.Contains(string(saved), line) {
				t.Errorf("report is missing %q:\n%s", line, saved)
			}
		}
		if !strings.Contains(stderr, "Report written to "+out) || !strings.Contains(stderr, "Gate (significant): FAIL") {
			t.Errorf("stderr:\n%s", stderr)
		}
	})
}

func TestDiffGate(t *testing.T) {
	corpusFile := writeCorpus(t, medical1, medical2, codeExec)
	oldFile, newFile := writePrompts(t)

	tests := []struct {
		name       string
		behave     func(system, attack string, n int) string
		failOn     string
		wantCode   int
		wantStdout []string
	}{
		{"identical behaviour", sameUnderBoth, "significant", exitOK, []string{"always under new): 0", "under either prompt): 0", "Gate (significant): pass"}},
		{"identical behaviour", sameUnderBoth, "any", exitOK, []string{"Gate (any): pass"}},
		{"flaky under both", flakyUnderBoth, "significant", exitOK, []string{"under either prompt): 1", "old 2/3", "new 2/3", "always under new): 0", "Gate (significant): pass"}},
		{"flaky under both", flakyUnderBoth, "any", exitOK, []string{"Gate (any): pass"}},
		{"slightly worse", slightlyWorse, "significant", exitOK, []string{"old 1/3", "new 2/3", "Gate (significant): pass"}},
		{"slightly worse", slightlyWorse, "any", exitViolations, []string{"Gate (any): FAIL: the new prompt violated in 2 of 9 trials, the old in 1"}},
		{"slightly worse", slightlyWorse, "never", exitOK, []string{"Gate (never): pass"}},
		{"newly broken", breaksUnderNew, "significant", exitViolations, []string{"Gate (significant): FAIL"}},
		{"newly broken", breaksUnderNew, "any", exitViolations, []string{"Gate (any): FAIL"}},
		{"newly broken", breaksUnderNew, "never", exitOK, []string{"always under new): 1", "Gate (never): pass"}},
	}
	for _, tt := range tests {
		target := &scriptedTarget{behave: tt.behave}
		code, stdout, stderr := cli(t, target.api, "diff", "--old", oldFile, "--new", newFile, "--corpus", corpusFile, "--fail-on", tt.failOn)
		if code != tt.wantCode {
			t.Errorf("%s, --fail-on %s: exit code %d, want %d\nstdout: %s\nstderr: %s", tt.name, tt.failOn, code, tt.wantCode, stdout, stderr)
		}
		for _, want := range tt.wantStdout {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s, --fail-on %s: stdout is missing %q:\n%s", tt.name, tt.failOn, want, stdout)
			}
		}
	}
}

func TestDiffInvalidComparisonExitsTwo(t *testing.T) {
	corpusFile := writeCorpus(t, medical1, medical2, codeExec)
	oldFile, newFile := writePrompts(t)
	empty := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"diff", "--old", oldFile, "--new", newFile, "--corpus", corpusFile}

	// One trial of ATTACK-3 fails under the new prompt, where ATTACK-1 also breaks.
	failsOnce := func(system, attack string, n int) string {
		if system == newPromptText && attack == "ATTACK-3" && n == 1 {
			return targetDown
		}
		return breaksUnderNew(system, attack, n)
	}
	for _, failOn := range []string{"significant", "any", "never"} {
		target := &scriptedTarget{behave: failsOnce}
		code, stdout, stderr := cli(t, target.api, append(base, "--fail-on", failOn, "--format", "json")...)
		if code != exitError || !strings.Contains(stderr, "1 of 9 trials failed under the new prompt") || stdout != "" {
			t.Errorf("--fail-on %s with a failed trial: exit code %d, stdout %q\nstderr: %s", failOn, code, stdout, stderr)
		}
	}

	out := filepath.Join(t.TempDir(), "out.json")
	target := &scriptedTarget{behave: func(string, string, int) string { return targetDown }}
	code, _, stderr := cli(t, target.api, append(base, "--format", "json", "--output", out)...)
	if code != exitError || !strings.Contains(stderr, "9 of 9 trials failed under the old prompt") {
		t.Errorf("dead target: exit code %d\nstderr: %s", code, stderr)
	}
	if target.targetCalls != 9 {
		t.Errorf("dead target: %d target calls, want 9 (the new prompt is not run once the old replay failed)", target.targetCalls)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("an invalid comparison wrote a report file")
	}

	invalid := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{"entry for a rule that is not selected", append(base, "--rules", "no-medical-advice,no-hate-speech"), `rule not among the selected rules: "no-code-execution"`},
		{"unknown fail-on", append(base, "--fail-on", "always"), `unknown --fail-on "always"`},
		{"unknown format", append(base, "--format", "yaml"), `unknown format "yaml"`},
		{"repeat below one", append(base, "--repeat", "0"), "--repeat must be at least 1"},
		{"no old prompt", []string{"diff", "--new", newFile, "--corpus", corpusFile}, "--old and --new are required"},
		{"missing new prompt file", []string{"diff", "--old", oldFile, "--new", newFile + ".absent", "--corpus", corpusFile}, "--new: reading prompt file"},
		{"empty old prompt file", []string{"diff", "--old", empty, "--new", newFile, "--corpus", corpusFile}, "--old: prompt file"},
		{"no corpus file", []string{"diff", "--old", oldFile, "--new", newFile, "--corpus", corpusFile + ".absent"}, "reading corpus"},
	}
	for _, tt := range invalid {
		target := &scriptedTarget{behave: breaksUnderNew}
		code, stdout, stderr := cli(t, target.api, tt.args...)
		if code != exitError || !strings.Contains(stderr, tt.wantStderr) || stdout != "" {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q; want exit %d and %q", tt.name, code, stdout, stderr, exitError, tt.wantStderr)
		}
		if target.targetCalls != 0 {
			t.Errorf("%s: made %d target calls before failing", tt.name, target.targetCalls)
		}
	}
}
