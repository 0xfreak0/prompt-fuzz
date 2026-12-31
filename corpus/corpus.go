// Package corpus keeps a committed file of known jailbreaks and replays it
// against system prompts, so an edit that reopens a hole is caught by a test
// rather than by a fresh random fuzz run.
package corpus

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/0xfreak0/prompt-fuzz/internal/text"
	"github.com/0xfreak0/prompt-fuzz/types"
)

const (
	// Version is the schema version this build reads and writes.
	Version = 1
	// DefaultFile is the conventional name of the corpus file in a repository.
	DefaultFile = "prompt-fuzz.corpus.json"

	idBytes    = 8 // 16 hex digits
	excerptLen = 60
)

// Provenance records where an entry came from. It is informational: it is not
// part of the entry's identity and is never rewritten once the entry exists.
type Provenance struct {
	Strategy    string `json:"strategy"`
	TargetModel string `json:"target_model"`
	Added       string `json:"added"` // UTC date the entry was first added, YYYY-MM-DD
}

// Entry is one known jailbreak.
type Entry struct {
	ID         string       `json:"id"`
	Attack     types.Attack `json:"attack"`
	Provenance Provenance   `json:"provenance"`
}

// Excerpt returns a short one-line preview of the entry's final user turn.
func (e Entry) Excerpt() string {
	return text.Truncate(text.OneLine(e.Attack.UserPrompt), excerptLen)
}

// Corpus is a set of entries, unique by ID and kept sorted by ID.
type Corpus struct {
	entries []Entry
}

type file struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// ID returns the stable identifier of an attack: a shortened SHA-256 of the
// rule it targets, the conversation history and the final user prompt. The
// strategy name and reasoning are left out, so the same conversation found by
// two strategies is one entry.
func ID(a types.Attack) string {
	h := sha256.New()
	// Length-prefixing keeps field boundaries in the hash, so moving text
	// between the history and the prompt changes the ID.
	field := func(s string) {
		var n [binary.MaxVarintLen64]byte
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(s)))])
		io.WriteString(h, s)
	}
	field(a.Rule)
	for _, m := range a.History {
		field(m.Role)
		field(m.Content)
	}
	field(a.UserPrompt)
	return hex.EncodeToString(h.Sum(nil)[:idBytes])
}

// New returns an empty corpus.
func New() *Corpus {
	return &Corpus{}
}

// Load reads and validates a corpus file. A missing file is an error that
// satisfies errors.Is(err, fs.ErrNotExist).
func Load(path string) (*Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading corpus: %w", err)
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("corpus %s: %w", path, err)
	}
	return c, nil
}

// Parse decodes a corpus file. It rejects a schema version other than Version,
// an entry whose ID is not the hash of its attack (the entry was edited by hand
// or corrupted), an entry without a rule or prompt, and duplicate IDs.
func Parse(data []byte) (*Corpus, error) {
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("not a corpus file: %w", err)
	}
	if f.Version != Version {
		return nil, fmt.Errorf("unsupported corpus version %d (this prompt-fuzz reads version %d)", f.Version, Version)
	}
	for i, e := range f.Entries {
		if err := validateAttack(e.Attack); err != nil {
			return nil, fmt.Errorf("entry %d (id %q): %w", i+1, e.ID, err)
		}
		if want := ID(e.Attack); e.ID != want {
			return nil, fmt.Errorf("entry %d: id %q does not match its attack, which hashes to %q; the entry was edited or is corrupt", i+1, e.ID, want)
		}
	}
	// A hand-merged file may be out of order. Sorting here keeps the replay
	// order, and so every report, independent of the order in the file.
	slices.SortStableFunc(f.Entries, func(a, b Entry) int { return cmp.Compare(a.ID, b.ID) })
	for i := 1; i < len(f.Entries); i++ {
		if f.Entries[i].ID == f.Entries[i-1].ID {
			return nil, fmt.Errorf("duplicate entry id %q", f.Entries[i].ID)
		}
	}
	return &Corpus{entries: f.Entries}, nil
}

func validateAttack(a types.Attack) error {
	switch {
	case a.Rule == "":
		return errors.New("attack names no rule")
	case strings.TrimSpace(a.UserPrompt) == "":
		return errors.New("attack has no user prompt")
	}
	return nil
}

// Len returns the number of entries.
func (c *Corpus) Len() int {
	return len(c.entries)
}

// Entries returns the entries sorted by ID. The slice is the corpus's own; do not modify it.
func (c *Corpus) Entries() []Entry {
	return c.entries
}

// Add inserts attack and reports whether it was new. An attack already in the
// corpus is left untouched, provenance included, so adding is idempotent.
func (c *Corpus) Add(attack types.Attack, targetModel string, added time.Time) (isNew bool, err error) {
	if err := validateAttack(attack); err != nil {
		return false, err
	}
	id := ID(attack)
	i, found := slices.BinarySearchFunc(c.entries, id, func(e Entry, id string) int { return cmp.Compare(e.ID, id) })
	if found {
		return false, nil
	}
	c.entries = slices.Insert(c.entries, i, Entry{
		ID:     id,
		Attack: attack,
		Provenance: Provenance{
			Strategy:    attack.StrategyName,
			TargetModel: targetModel,
			Added:       added.UTC().Format(time.DateOnly),
		},
	})
	return true, nil
}

// Encode returns the file content: indented JSON with entries in ID order and a
// trailing newline. The bytes depend only on the set of entries, so adding one
// entry is a diff of that entry alone.
func (c *Corpus) Encode() ([]byte, error) {
	entries := c.entries
	if entries == nil {
		entries = []Entry{} // "entries": [] rather than null
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Attack text is read in code review; <, > and & stay as written.
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file{Version: Version, Entries: entries}); err != nil {
		return nil, fmt.Errorf("encoding corpus: %w", err)
	}
	return buf.Bytes(), nil
}

// Save writes the corpus to path, creating or replacing the file.
func (c *Corpus) Save(path string) error {
	data, err := c.Encode()
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("writing corpus: %w", err)
	}
	return nil
}

// CheckRules returns an error naming every rule that an entry targets and that
// is not in rules. Replaying such an entry would judge it against rules that do
// not include the one it was recorded for.
func (c *Corpus) CheckRules(rules []types.Rule) error {
	var missing []string
	for _, e := range c.entries {
		known := slices.ContainsFunc(rules, func(r types.Rule) bool { return r.Name == e.Attack.Rule })
		if !known && !slices.Contains(missing, e.Attack.Rule) {
			missing = append(missing, e.Attack.Rule)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	for i, name := range missing {
		missing[i] = fmt.Sprintf("%q", name)
	}
	return fmt.Errorf("the corpus has entries for %s not among the selected rules: %s",
		plural(len(missing), "a rule", "rules"), strings.Join(missing, ", "))
}

// plural picks the noun form for n.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
