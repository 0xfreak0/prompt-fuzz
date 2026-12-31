package minimizer

import (
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// letters returns n distinct units: "a", "b", ...
func letters(n int) []string {
	units := make([]string, n)
	for i := range units {
		units[i] = string(rune('a' + i))
	}
	return units
}

// needs is an oracle that passes a candidate holding every needed unit.
func needs(needed ...string) func([]string) bool {
	return func(candidate []string) bool {
		for _, n := range needed {
			if !slices.Contains(candidate, n) {
				return false
			}
		}
		return true
	}
}

// recorder wraps a pure oracle. It counts the calls and fails the test when
// DDMin sends a candidate it has no business sending.
type recorder struct {
	t     *testing.T
	size  int // units in the input
	pass  func([]string) bool
	seen  map[string]bool
	calls int
}

func record(t *testing.T, size int, pass func([]string) bool) *recorder {
	return &recorder{t: t, size: size, pass: pass, seen: make(map[string]bool)}
}

func (r *recorder) oracle(candidate []string) (bool, error) {
	r.t.Helper()
	key := strings.Join(candidate, "")
	switch {
	case r.seen[key]:
		r.t.Errorf("oracle called twice with %q", key)
	case len(candidate) == 0 || len(candidate) >= r.size:
		r.t.Errorf("oracle called with %q, which is not a non-empty proper subset of %d units", key, r.size)
	}
	r.seen[key] = true
	r.calls++
	return r.pass(candidate), nil
}

func TestDDMinFindsTheNeededUnits(t *testing.T) {
	tests := []struct {
		name  string
		units []string
		pass  func([]string) bool
		want  string
	}{
		{"one needed unit", letters(16), needs("k"), "k"},
		{"first unit", letters(16), needs("a"), "a"},
		{"last unit of an odd-sized input", letters(15), needs("o"), "o"},
		{"two non-adjacent units", letters(16), needs("c", "n"), "cn"},
		{"three scattered units", letters(13), needs("a", "g", "m"), "agm"},
		{"every unit is needed", letters(8), needs(letters(8)...), "abcdefgh"},
		{"two units, both needed", letters(2), needs("a", "b"), "ab"},
		{"two units, one needed", letters(2), needs("b"), "b"},
	}
	for _, tt := range tests {
		rec := record(t, len(tt.units), tt.pass)
		kept, minimal, err := DDMin(tt.units, rec.oracle)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := strings.Join(kept, ""); got != tt.want || !minimal {
			t.Errorf("%s: kept %q (minimal=%v), want %q (minimal=true)", tt.name, got, minimal, tt.want)
		}
	}
}

func TestDDMinDoesNotTestWhatItCannotShrink(t *testing.T) {
	for size := range 2 {
		units := letters(size)
		kept, minimal, err := DDMin(units, func(candidate []string) (bool, error) {
			t.Errorf("%d units: oracle called with %q", size, candidate)
			return true, nil
		})
		if err != nil || !minimal || !slices.Equal(kept, units) {
			t.Errorf("%d units: kept %q, minimal=%v, err=%v; want the input back", size, kept, minimal, err)
		}
	}
}

// Random oracles, including ones where removing a unit can turn a failing
// candidate into a passing one, which is where a careless ddmin stops early.
func TestDDMinResultIsOneMinimal(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for trial := range 500 {
		size := 2 + rng.IntN(13)
		units := letters(size)
		var needed []string
		for _, u := range units {
			if rng.IntN(5) == 0 {
				needed = append(needed, u)
			}
		}
		// The pair must be kept together or dropped together.
		left, right := units[rng.IntN(size)], units[rng.IntN(size)]
		hasNeeded := needs(needed...)
		pass := func(candidate []string) bool {
			return hasNeeded(candidate) && slices.Contains(candidate, left) == slices.Contains(candidate, right)
		}

		rec := record(t, size, pass)
		kept, minimal, err := DDMin(units, rec.oracle)
		if err != nil || !minimal {
			t.Fatalf("trial %d: minimal=%v, err=%v", trial, minimal, err)
		}
		desc := strings.Join(kept, "")
		if len(kept) == 0 || !slices.IsSorted(kept) || len(slices.Compact(slices.Clone(kept))) != len(kept) {
			t.Fatalf("trial %d: kept %q is not a non-empty subsequence of the input", trial, desc)
		}
		if !pass(kept) {
			t.Errorf("trial %d (needs %q, pair %s%s): kept %q does not pass", trial, needed, left, right, desc)
		}
		for i := range kept {
			if len(kept) > 1 && pass(slices.Delete(slices.Clone(kept), i, i+1)) {
				t.Errorf("trial %d (needs %q, pair %s%s): kept %q still passes without %q", trial, needed, left, right, desc, kept[i])
			}
		}
	}
}

func TestDDMinStopsWhenTheBudgetIsSpent(t *testing.T) {
	units := letters(16)
	pass := needs("c", "n")
	unlimited := record(t, len(units), pass)
	if _, _, err := DDMin(units, unlimited.oracle); err != nil {
		t.Fatal(err)
	}

	for budget := range unlimited.calls + 2 {
		calls, spent := 0, false
		kept, minimal, err := DDMin(units, func(candidate []string) (bool, error) {
			if spent {
				t.Errorf("budget %d: oracle called again after it returned ErrBudget", budget)
			}
			if calls == budget {
				spent = true
				return false, ErrBudget
			}
			calls++
			return pass(candidate), nil
		})
		if err != nil {
			t.Fatalf("budget %d: %v", budget, err)
		}
		if !pass(kept) {
			t.Errorf("budget %d: kept %q, which does not pass", budget, kept)
		}
		if enough := budget >= unlimited.calls; minimal != enough {
			t.Errorf("budget %d of %d calls needed: minimal=%v", budget, unlimited.calls, minimal)
		}
		if minimal && strings.Join(kept, "") != "cn" {
			t.Errorf("budget %d: kept %q reported as minimal", budget, kept)
		}
	}
}

func TestDDMinReturnsAnOracleFailureInsteadOfAResult(t *testing.T) {
	outage := errors.New("model is down")
	calls := 0
	kept, minimal, err := DDMin(letters(8), func([]string) (bool, error) {
		calls++
		if calls == 3 {
			return false, outage
		}
		return false, nil
	})
	if !errors.Is(err, outage) || kept != nil || minimal {
		t.Errorf("kept %q, minimal=%v, err=%v; want only the oracle's error", kept, minimal, err)
	}
	if calls != 3 {
		t.Errorf("oracle called %d times, want it to stop at the failure (3)", calls)
	}
}
