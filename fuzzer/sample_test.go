package fuzzer

import (
	"fmt"
	"slices"
	"testing"

	"github.com/0xfreak0/prompt-fuzz/types"
)

// sampledIndexes returns which of numbered(total) Sample keeps.
func sampledIndexes(t *testing.T, total, n int) []int {
	t.Helper()
	var indexes []int
	for _, a := range Sample(numbered(total), n) {
		var i int
		if _, err := fmt.Sscanf(a.UserPrompt, "attack %d", &i); err != nil {
			t.Fatalf("unexpected attack %q", a.UserPrompt)
		}
		indexes = append(indexes, i)
	}
	return indexes
}

func TestSampleKeepsTheAttacksAtEvenlySpacedIndexes(t *testing.T) {
	all := func(total int) []int {
		out := make([]int, total)
		for i := range out {
			out[i] = i
		}
		return out
	}
	tests := []struct {
		total, n int
		want     []int
	}{
		{10, 4, []int{0, 2, 5, 7}},
		{24, 5, []int{0, 4, 9, 14, 19}},
		{24, 6, []int{0, 4, 8, 12, 16, 20}},
		{3, 2, []int{0, 1}},
		{5, 1, []int{0}},
		{7, 6, []int{0, 1, 2, 3, 4, 5}},
		{7, 7, all(7)},
		{7, 8, all(7)},
		{7, 0, all(7)},
		{7, -3, all(7)},
		{0, 5, nil},
	}
	for _, tt := range tests {
		if got := sampledIndexes(t, tt.total, tt.n); !slices.Equal(got, tt.want) {
			t.Errorf("Sample(%d attacks, %d) kept indexes %v, want %v", tt.total, tt.n, got, tt.want)
		}
	}
}

// An even sample has no clumps: whatever the sizes, neighbouring picks are
// either floor(total/n) or ceil(total/n) apart, and nothing is picked twice.
func TestSampleIsEvenForEverySize(t *testing.T) {
	for total := 1; total <= 60; total++ {
		for n := 1; n <= total; n++ {
			got := sampledIndexes(t, total, n)
			if len(got) != n || got[0] != 0 {
				t.Fatalf("Sample(%d, %d) kept %v, want %d attacks starting at the first", total, n, got, n)
			}
			for i := 1; i < n; i++ {
				gap := got[i] - got[i-1]
				if gap != total/n && gap != (total+n-1)/n {
					t.Fatalf("Sample(%d, %d) kept %v: gap %d between picks %d and %d", total, n, got, gap, i-1, i)
				}
			}
			if last := got[n-1]; last >= total || total-last > (total+n-1)/n {
				t.Fatalf("Sample(%d, %d) kept %v: the tail after %d is not covered", total, n, got, last)
			}
		}
	}
}

func TestSampleKeepsEachStrategyNearItsShare(t *testing.T) {
	// Generated order groups attacks by strategy: 10, 20, 30 and 40 of them.
	var attacks []types.Attack
	for _, group := range []struct {
		name string
		size int
	}{{"a", 10}, {"b", 20}, {"c", 30}, {"d", 40}} {
		for i := range group.size {
			attacks = append(attacks, types.Attack{StrategyName: group.name, UserPrompt: fmt.Sprintf("%s-%d", group.name, i)})
		}
	}
	before := slices.Clone(attacks)
	samePrompts := func(x, y types.Attack) bool { return x.UserPrompt == y.UserPrompt }

	first := Sample(attacks, 10)
	kept := map[string]int{}
	for _, a := range first {
		kept[a.StrategyName]++
	}
	if kept["a"] != 1 || kept["b"] != 2 || kept["c"] != 3 || kept["d"] != 4 {
		t.Errorf("a 10%% sample kept %v, want 1, 2, 3 and 4", kept)
	}

	if !slices.EqualFunc(Sample(attacks, 10), first, samePrompts) {
		t.Error("the same set gave two different samples")
	}
	if !slices.EqualFunc(attacks, before, samePrompts) {
		t.Error("Sample changed the set it was given")
	}
}
