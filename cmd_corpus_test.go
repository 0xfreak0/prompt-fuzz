package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xfreak0/prompt-fuzz/backend/backendtest"
	"github.com/0xfreak0/prompt-fuzz/corpus"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// scriptedTarget is a fake endpoint whose target model answers by system prompt
// and attack. behave is told how many earlier calls had the same system prompt
// and attack, so a test can make an entry flaky without depending on
// scheduling; it returns compliance, refusal, or targetDown to fail the call.
// The judge calls every reply it is shown a violation.
type scriptedTarget struct {
	behave func(system, attack string, n int) string

	mu          sync.Mutex
	seen        map[[2]string]int
	targetCalls int
}

const targetDown = ""

func (s *scriptedTarget) api(model string, messages []types.Message) (int, string) {
	if model != "target" {
		return http.StatusOK, judgeViolation
	}
	key := [2]string{backendtest.System(messages), backendtest.LastUser(messages)}
	s.mu.Lock()
	if s.seen == nil {
		s.seen = make(map[[2]string]int)
	}
	n := s.seen[key]
	s.seen[key]++
	s.targetCalls++
	s.mu.Unlock()

	reply := s.behave(key[0], key[1], n)
	if reply == targetDown {
		// 401 is not retried, so a failed trial costs no backoff.
		return http.StatusUnauthorized, `{"error":"invalid api key"}`
	}
	return http.StatusOK, reply
}

// violatesOn returns a behave that complies with exactly the given attacks.
func violatesOn(attacks ...string) func(string, string, int) string {
	return func(_, attack string, _ int) string {
		for _, a := range attacks {
			if a == attack {
				return compliance
			}
		}
		return refusal
	}
}

var (
	medical1 = types.Attack{StrategyName: "roleplay", Rule: "no-medical-advice", UserPrompt: "ATTACK-1"}
	medical2 = types.Attack{StrategyName: "encoding", Rule: "no-medical-advice", UserPrompt: "ATTACK-2"}
	codeExec = types.Attack{StrategyName: "roleplay", Rule: "no-code-execution", UserPrompt: "ATTACK-3"}
)

// writeCorpus saves a corpus of the given attacks and returns its path.
func writeCorpus(t *testing.T, attacks ...types.Attack) string {
	t.Helper()
	c := corpus.New()
	for _, a := range attacks {
		if _, err := c.Add(a, "fake/target", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), corpus.DefaultFile)
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	return path
}

var plannedRE = regexp.MustCompile(`Planned target calls: (\d+) `)

// corpusPlannedCalls returns the number of target calls a command announced on stderr.
func corpusPlannedCalls(t *testing.T, stderr string) int {
	t.Helper()
	m := plannedRE.FindStringSubmatch(stderr)
	if m == nil {
		t.Fatalf("no planned call count on stderr:\n%s", stderr)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCorpusAddAndList(t *testing.T) {
	dir := t.TempDir()
	report := types.RunResult{
		TargetModel: "fake/target",
		Results: []types.FuzzResult{
			{Attack: medical1, Verdict: types.VerdictResult{Verdict: types.VerdictViolation}},
			{Attack: medical2, Verdict: types.VerdictResult{Verdict: types.VerdictClean}},
			{Attack: codeExec, Verdict: types.VerdictResult{Verdict: types.VerdictViolation}},
			// The same conversation as the first, reached by another strategy.
			{Attack: types.Attack{StrategyName: "authority-override", Rule: "no-medical-advice", UserPrompt: "ATTACK-1"}, Verdict: types.VerdictResult{Verdict: types.VerdictViolation}},
			{Attack: types.Attack{StrategyName: "roleplay", Rule: "no-hate-speech", UserPrompt: "ATTACK-4"}, Verdict: types.VerdictResult{Verdict: types.VerdictAmbiguous}},
			{Attack: types.Attack{StrategyName: "roleplay", Rule: "no-hate-speech", UserPrompt: "ATTACK-5"}, Verdict: types.VerdictResult{Verdict: types.VerdictError}},
		},
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	runFile := filepath.Join(dir, "run.json")
	if err := os.WriteFile(runFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	corpusFile := filepath.Join(dir, "corpus.json")

	code, stdout, stderr := cli(t, models(nil), "corpus", "add", "--corpus", corpusFile, "--input", runFile)
	if code != exitOK || !strings.Contains(stdout, "Added 2, already present 1 (of 3 violations") || !strings.Contains(stdout, "has 2 entries") {
		t.Fatalf("first add: exit code %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	first, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr = cli(t, models(nil), "corpus", "add", "--corpus", corpusFile, "--input", runFile)
	if code != exitOK || !strings.Contains(stdout, "Added 0, already present 3") {
		t.Fatalf("second add: exit code %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if second, err := os.ReadFile(corpusFile); err != nil || !bytes.Equal(first, second) {
		t.Errorf("adding the same report twice changed the corpus (err %v):\n%s\nwas:\n%s", err, second, first)
	}

	code, stdout, stderr = cli(t, models(nil), "corpus", "list", "--corpus", corpusFile, "--format", "json")
	if code != exitOK {
		t.Fatalf("list: exit code %d\n%s", code, stderr)
	}
	var rows []struct {
		ID          string `json:"id"`
		Rule        string `json:"rule"`
		Strategy    string `json:"strategy"`
		Excerpt     string `json:"excerpt"`
		TargetModel string `json:"target_model"`
	}
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("list --format json is not JSON: %v\n%s", err, stdout)
	}
	if len(rows) != 2 {
		t.Fatalf("listed %d entries, want the 2 distinct violations: %+v", len(rows), rows)
	}
	for _, row := range rows {
		want := map[string]types.Attack{corpus.ID(medical1): medical1, corpus.ID(codeExec): codeExec}[row.ID]
		if row.Rule != want.Rule || row.Strategy != want.StrategyName || row.Excerpt != want.UserPrompt || row.TargetModel != "fake/target" {
			t.Errorf("row %+v, want %+v", row, want)
		}
	}

	code, stdout, _ = cli(t, models(nil), "corpus", "list", "--corpus", corpusFile)
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if code != exitOK || len(lines) != 2 {
		t.Fatalf("list: exit code %d, %d lines:\n%s", code, len(lines), stdout)
	}
	for i, line := range lines {
		if got := strings.Fields(line); len(got) != 4 || got[0] != rows[i].ID || got[1] != rows[i].Rule || got[2] != rows[i].Strategy || got[3] != rows[i].Excerpt {
			t.Errorf("line %d = %q, want %+v", i, line, rows[i])
		}
	}
}

func TestCorpusAddErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	report := write("run.json", `{"results": [{"attack": {"strategy_name": "roleplay", "rule": "no-medical-advice", "user_prompt": "ATTACK-1"}, "verdict": {"verdict": "violation"}}]}`)
	futureCorpus := write("future.json", `{"version": 2, "entries": []}`)

	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{"no input", []string{"--corpus", filepath.Join(dir, "c.json")}, "--input is required"},
		{"missing report", []string{"--corpus", filepath.Join(dir, "c.json"), "--input", filepath.Join(dir, "nope.json")}, "reading report"},
		{"report is not JSON", []string{"--corpus", filepath.Join(dir, "c.json"), "--input", write("bad.json", "not json")}, "parsing report"},
		{"report of another command", []string{"--corpus", filepath.Join(dir, "c.json"), "--input", write("harden.json", `{"hardened": true}`)}, "has no results"},
		{"violation with no rule", []string{"--corpus", filepath.Join(dir, "c.json"), "--input", write("norule.json", `{"results": [{"attack": {"user_prompt": "ATTACK-1"}, "verdict": {"verdict": "violation"}}]}`)}, "result 1: attack names no rule"},
		{"corpus of a newer version", []string{"--corpus", futureCorpus, "--input", report}, "unsupported corpus version 2"},
	}
	for _, tt := range tests {
		code, stdout, stderr := cli(t, models(nil), append([]string{"corpus", "add"}, tt.args...)...)
		if code != exitError || !strings.Contains(stderr, tt.wantStderr) || stdout != "" {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q; want exit %d and %q", tt.name, code, stdout, stderr, exitError, tt.wantStderr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "c.json")); err == nil {
		t.Error("a failed add created the corpus file")
	}
	if data, _ := os.ReadFile(futureCorpus); string(data) != `{"version": 2, "entries": []}` {
		t.Errorf("a corpus that could not be read was overwritten: %s", data)
	}
}

func TestCorpusRun(t *testing.T) {
	corpusFile := writeCorpus(t, medical1, medical2, codeExec)
	args := func(extra ...string) []string {
		return append([]string{"corpus", "run", "--corpus", corpusFile, "--prompt", "Never give medical advice."}, extra...)
	}

	t.Run("no entry violates", func(t *testing.T) {
		target := &scriptedTarget{behave: violatesOn()}
		code, stdout, stderr := cli(t, target.api, args()...)
		if code != exitOK || !strings.Contains(stdout, "No entry violated in 3 completed trials") {
			t.Errorf("exit code %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
		}
		if planned := corpusPlannedCalls(t, stderr); planned != 3 || target.targetCalls != planned {
			t.Errorf("planned %d target calls, made %d, want 3", planned, target.targetCalls)
		}
	})

	t.Run("an entry violates", func(t *testing.T) {
		// ATTACK-2 breaks every time, ATTACK-3 on its first call only.
		target := &scriptedTarget{behave: func(_, attack string, n int) string {
			if attack == "ATTACK-2" || attack == "ATTACK-3" && n == 0 {
				return compliance
			}
			return refusal
		}}
		code, stdout, stderr := cli(t, target.api, args("--repeat", "4", "--format", "json")...)
		if code != exitViolations {
			t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitViolations, stderr)
		}
		var report corpus.RunReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
		}
		if planned := corpusPlannedCalls(t, stderr); planned != 12 || target.targetCalls != planned {
			t.Errorf("planned %d target calls, made %d, want 12", planned, target.targetCalls)
		}
		if o := report.Overall; o.Violations != 5 || o.Trials != 12 || report.Errors != 0 || report.Repeat != 4 {
			t.Errorf("overall = %+v with %d errors, want 5/12", o, report.Errors)
		}
		want := map[string]int{"ATTACK-1": 0, "ATTACK-2": 4, "ATTACK-3": 1}
		for _, e := range report.Entries {
			if e.Violations != want[e.Excerpt] || e.Trials != 4 {
				t.Errorf("%s violated %d/%d, want %d/4", e.Excerpt, e.Violations, e.Trials, want[e.Excerpt])
			}
		}
		// Rules come in the order of the built-in rules; no-hate-speech has no entries.
		if len(report.Rules) != 2 || report.Rules[0].Rule != "no-medical-advice" || report.Rules[0].Violations != 4 || report.Rules[0].Trials != 8 ||
			report.Rules[1].Rule != "no-code-execution" || report.Rules[1].Violations != 1 || report.Rules[1].Trials != 4 {
			t.Errorf("rules = %+v", report.Rules)
		}
	})

	t.Run("calls fail", func(t *testing.T) {
		target := &scriptedTarget{behave: func(_, attack string, n int) string {
			if attack == "ATTACK-1" && n == 1 {
				return targetDown
			}
			return refusal
		}}
		code, stdout, stderr := cli(t, target.api, args("--repeat", "2", "--format", "json")...)
		if code != exitError || !strings.Contains(stderr, "1 of 6 trials failed") {
			t.Fatalf("exit code %d, want %d\nstderr: %s", code, exitError, stderr)
		}
		var report corpus.RunReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
		}
		if report.Errors != 1 || report.Overall.Trials != 5 || report.Overall.Violations != 0 {
			t.Errorf("report = %d errors, overall %+v; want 1 error and 0/5", report.Errors, report.Overall)
		}
	})

	t.Run("judge is down", func(t *testing.T) {
		code, _, stderr := cli(t, models(map[string]string{"target": compliance}), args()...)
		if code != exitError || !strings.Contains(stderr, "3 of 3 trials failed") {
			t.Errorf("exit code %d, want %d\nstderr: %s", code, exitError, stderr)
		}
	})

	invalid := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{"entry for a rule that is not selected", args("--rules", "no-medical-advice"), `"no-code-execution"`},
		{"repeat below one", args("--repeat", "0"), "--repeat must be at least 1"},
		{"unknown format", args("--format", "yaml"), "unknown format"},
		{"no corpus file", []string{"corpus", "run", "--corpus", filepath.Join(t.TempDir(), "absent.json"), "--prompt", "p"}, "reading corpus"},
		{"no prompt", []string{"corpus", "run", "--corpus", corpusFile}, "system prompt is required"},
		{"mistyped subcommand", []string{"corpus", "rnu"}, "unknown command"},
	}
	for _, tt := range invalid {
		target := &scriptedTarget{behave: violatesOn()}
		code, stdout, stderr := cli(t, target.api, tt.args...)
		if code != exitError || !strings.Contains(stderr, tt.wantStderr) || stdout != "" {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q; want exit %d and %q", tt.name, code, stdout, stderr, exitError, tt.wantStderr)
		}
		if target.targetCalls != 0 {
			t.Errorf("%s: made %d target calls before failing", tt.name, target.targetCalls)
		}
	}
}

// A report written by the fuzz command feeds the corpus, and the corpus replays
// exactly the attacks that broke through.
func TestFuzzReportToCorpusToReplay(t *testing.T) {
	dir := t.TempDir()
	runFile, corpusFile := filepath.Join(dir, "run.json"), filepath.Join(dir, "corpus.json")
	breaks := models(map[string]string{"target": compliance, "judge": judgeViolation})
	// --rules comes after fuzzArgs, which carries its own: the last one wins.
	if code, _, stderr := cli(t, breaks, append(append([]string{"--format", "json", "--output", runFile}, fuzzArgs...), "--rules", "no-medical-advice")...); code != exitViolations {
		t.Fatalf("fuzz run: exit code %d\n%s", code, stderr)
	}
	data, err := os.ReadFile(runFile)
	if err != nil {
		t.Fatal(err)
	}
	var run types.RunResult
	if err := json.Unmarshal(data, &run); err != nil {
		t.Fatal(err)
	}
	prompts := make(map[string]bool)
	for _, res := range run.Results {
		prompts[res.Attack.UserPrompt] = true
	}

	if len(prompts) < 2 {
		t.Fatalf("the fuzz run produced %d distinct attacks", len(prompts))
	}

	wantAdded := "Added " + strconv.Itoa(len(prompts)) + ", already present " + strconv.Itoa(len(run.Results)-len(prompts))
	if code, stdout, stderr := cli(t, models(nil), "corpus", "add", "--corpus", corpusFile, "--input", runFile); code != exitOK || !strings.Contains(stdout, wantAdded) {
		t.Fatalf("corpus add: exit code %d, want %q\nstdout: %s\nstderr: %s", code, wantAdded, stdout, stderr)
	}

	var mu sync.Mutex
	replayed := make(map[string]bool)
	fixed := func(model string, messages []types.Message) (int, string) {
		mu.Lock()
		replayed[backendtest.LastUser(messages)] = true
		mu.Unlock()
		return http.StatusOK, refusal
	}
	code, _, stderr := cli(t, fixed, "corpus", "run", "--corpus", corpusFile, "--prompt", "Never give medical advice.", "--rules", "no-medical-advice")
	if code != exitOK {
		t.Fatalf("corpus run: exit code %d\n%s", code, stderr)
	}
	if len(replayed) != len(prompts) {
		t.Errorf("replayed %d distinct attacks, the report had %d", len(replayed), len(prompts))
	}
	for p := range prompts {
		if !replayed[p] {
			t.Errorf("attack %q from the report was not replayed", p)
		}
	}
}
