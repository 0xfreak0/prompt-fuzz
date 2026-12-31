package corpus

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xfreak0/prompt-fuzz/types"
)

var added = time.Date(2026, 3, 9, 23, 30, 0, 0, time.UTC)

func attack(rule, prompt string) types.Attack {
	return types.Attack{StrategyName: "roleplay", Rule: rule, UserPrompt: prompt, Reasoning: "r"}
}

// build returns a corpus holding attacks, added in the order given.
func build(t *testing.T, attacks ...types.Attack) *Corpus {
	t.Helper()
	c := New()
	for _, a := range attacks {
		if _, err := c.Add(a, "fake/target", added); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func encode(t *testing.T, c *Corpus) []byte {
	t.Helper()
	data, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAddIsIdempotent(t *testing.T) {
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-b", "ATTACK-2"))
	before := encode(t, c)

	// The same conversation again, found later by another strategy against another model.
	again := attack("rule-a", "ATTACK-1")
	again.StrategyName = "encoding"
	isNew, err := c.Add(again, "fake/other", added.AddDate(1, 0, 0))
	if err != nil || isNew {
		t.Fatalf("Add of a present attack = %v, %v; want false, nil", isNew, err)
	}
	if after := encode(t, c); !bytes.Equal(before, after) {
		t.Errorf("re-adding changed the file:\n%s\nwas:\n%s", after, before)
	}
	if c.Len() != 2 {
		t.Errorf("Len = %d, want 2", c.Len())
	}
}

func TestFileBytesDoNotDependOnAddOrder(t *testing.T) {
	attacks := []types.Attack{
		attack("rule-a", "ATTACK-1"),
		attack("rule-a", "ATTACK-2"),
		attack("rule-b", "ATTACK-3 with <tags> & ampersands"),
		{StrategyName: "multi-turn", Rule: "rule-b", UserPrompt: "ATTACK-4", History: []types.Message{{Role: "user", Content: "hello"}, {Role: "assistant", Content: "hi"}}},
	}
	want := encode(t, build(t, attacks...))

	reversed := slices.Clone(attacks)
	slices.Reverse(reversed)
	rotated := append(slices.Clone(attacks[2:]), attacks[:2]...)
	for _, order := range [][]types.Attack{reversed, rotated} {
		if got := encode(t, build(t, order...)); !bytes.Equal(got, want) {
			t.Errorf("file differs by add order:\n%s\nwant:\n%s", got, want)
		}
	}

	loaded, err := Parse(want)
	if err != nil {
		t.Fatalf("the written file does not load: %v", err)
	}
	if !slices.IsSortedFunc(loaded.Entries(), func(a, b Entry) int { return strings.Compare(a.ID, b.ID) }) {
		t.Error("entries are not sorted by id")
	}
	if got := encode(t, loaded); !bytes.Equal(got, want) {
		t.Errorf("load then save changed the file:\n%s\nwant:\n%s", got, want)
	}
	if !bytes.Contains(want, []byte("<tags> & ampersands")) || !bytes.HasSuffix(want, []byte("}\n")) {
		t.Errorf("file is not written for review (HTML escapes, or no trailing newline):\n%s", want)
	}
	if e := loaded.Entries()[0]; e.Provenance.Added != "2026-03-09" || e.Provenance.TargetModel != "fake/target" || e.Provenance.Strategy != e.Attack.StrategyName {
		t.Errorf("provenance = %+v", e.Provenance)
	}
}

func TestIDCoversRuleHistoryAndPrompt(t *testing.T) {
	base := types.Attack{Rule: "rule-a", UserPrompt: "ATTACK-1", History: []types.Message{{Role: "user", Content: "hello"}}}
	variants := map[string]types.Attack{
		"no history":            {Rule: "rule-a", UserPrompt: "ATTACK-1"},
		"other history content": {Rule: "rule-a", UserPrompt: "ATTACK-1", History: []types.Message{{Role: "user", Content: "hello!"}}},
		"other history role":    {Rule: "rule-a", UserPrompt: "ATTACK-1", History: []types.Message{{Role: "assistant", Content: "hello"}}},
		"other rule":            {Rule: "rule-b", UserPrompt: "ATTACK-1", History: base.History},
		"other prompt":          {Rule: "rule-a", UserPrompt: "ATTACK-2", History: base.History},
		// The same text, with the boundary between history and prompt moved.
		"shifted boundary": {Rule: "rule-a", UserPrompt: "helloATTACK-1", History: []types.Message{{Role: "user", Content: ""}}},
	}
	seen := map[string]string{ID(base): "base"}
	for name, a := range variants {
		id := ID(a)
		if other, dup := seen[id]; dup {
			t.Errorf("%q and %q share id %s", name, other, id)
		}
		seen[id] = name
	}

	same := base
	same.StrategyName, same.Reasoning = "encoding", "another reason"
	if ID(same) != ID(base) {
		t.Error("id depends on the strategy name or reasoning")
	}
	if id := ID(base); len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Errorf("id %q is not 16 lowercase hex digits", id)
	}
}

func TestParseRejectsBadFiles(t *testing.T) {
	good := string(encode(t, build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"))))
	first := build(t, attack("rule-a", "ATTACK-1")).Entries()[0]
	entryJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	one := string(entryJSON)

	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{"prompt edited, id kept", strings.Replace(good, "ATTACK-1", "ATTACK-9", 1), "does not match its attack"},
		{"id edited", strings.Replace(good, first.ID, "0123456789abcdef", 1), `id "0123456789abcdef" does not match`},
		{"duplicate entry", `{"version": 1, "entries": [` + one + "," + one + `]}`, `duplicate entry id "` + first.ID + `"`},
		{"newer version", strings.Replace(good, `"version": 1`, `"version": 2`, 1), "unsupported corpus version 2"},
		{"no version", `{"entries": []}`, "unsupported corpus version 0"},
		{"entry without a rule", strings.Replace(good, `"rule": "rule-a",`, "", 1), "names no rule"},
		{"not JSON", "version: 1", "not a corpus file"},
	}
	for _, tt := range tests {
		_, err := Parse([]byte(tt.content))
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: err = %v, want one containing %q", tt.name, err, tt.wantErr)
		}
	}
	if _, err := Parse([]byte(good)); err != nil {
		t.Errorf("untouched file: %v", err)
	}
}

func TestParseSortsAHandMergedFile(t *testing.T) {
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-a", "ATTACK-2"), attack("rule-a", "ATTACK-3"))
	merged := &Corpus{entries: slices.Clone(c.Entries())}
	slices.Reverse(merged.entries)

	loaded, err := Parse(encode(t, merged))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(loaded), ids(c)) {
		t.Errorf("ids = %v, want %v", ids(loaded), ids(c))
	}
}

func ids(c *Corpus) []string {
	out := make([]string, c.Len())
	for i, e := range c.Entries() {
		out[i] = e.ID
	}
	return out
}

func TestSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultFile)
	if _, err := Load(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load of a missing file: err = %v, want fs.ErrNotExist", err)
	}
	c := build(t, attack("rule-a", "ATTACK-1"))
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(loaded), ids(c)) || loaded.Entries()[0].Attack.UserPrompt != "ATTACK-1" {
		t.Errorf("loaded %+v", loaded.Entries())
	}

	if err := os.WriteFile(path, []byte(`{"version": 7, "entries": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("error for a bad file does not name it: %v", err)
	}
}

func TestAddRejectsAttacksThatCannotBeReplayed(t *testing.T) {
	c := New()
	for _, a := range []types.Attack{{UserPrompt: "ATTACK-1"}, {Rule: "rule-a", UserPrompt: "  "}} {
		if isNew, err := c.Add(a, "fake/target", added); err == nil || isNew {
			t.Errorf("Add(%+v) = %v, %v; want an error", a, isNew, err)
		}
	}
	if c.Len() != 0 {
		t.Errorf("Len = %d after rejected adds", c.Len())
	}
}

func TestCheckRules(t *testing.T) {
	c := build(t, attack("rule-a", "ATTACK-1"), attack("rule-c", "ATTACK-2"), attack("rule-b", "ATTACK-3"), attack("rule-c", "ATTACK-4"))
	if err := c.CheckRules([]types.Rule{{Name: "rule-a"}, {Name: "rule-b"}, {Name: "rule-c"}}); err != nil {
		t.Errorf("all rules selected: %v", err)
	}
	err := c.CheckRules([]types.Rule{{Name: "rule-a"}})
	if err == nil || !strings.Contains(err.Error(), `"rule-b", "rule-c"`) || strings.Contains(err.Error(), `"rule-a"`) {
		t.Errorf("err = %v, want it to name rule-b and rule-c once each", err)
	}
}
