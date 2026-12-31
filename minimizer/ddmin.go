package minimizer

import (
	"errors"
	"slices"
)

// ErrBudget is returned by an oracle that will not test another candidate.
// DDMin then stops and returns the smallest candidate that has passed so far.
var ErrBudget = errors.New("oracle call budget is spent")

// DDMin shrinks units to a subsequence that still passes oracle, by delta
// debugging (Zeller's ddmin). It splits the current candidate into n chunks
// and tests each chunk, then each complement (the candidate without one
// chunk). A candidate that passes replaces the current one; when none does, n
// doubles, until the chunks are single units.
//
// units itself must pass: DDMin does not test it. Nor does it test the empty
// candidate, so a caller for whom nothing at all is a valid result tests that
// first. oracle is only called with non-empty proper subsequences of units,
// and never twice with the same one.
//
// minimal reports that kept is 1-minimal: removing any single unit from it
// fails the oracle (a single unit is never removed, since that leaves the
// untested empty candidate). It is false when oracle returned ErrBudget before
// that was established; kept is then the smallest candidate that passed. Any
// other oracle error is returned as is, with no result.
func DDMin[T any](units []T, oracle func(candidate []T) (bool, error)) (kept []T, minimal bool, err error) {
	seen := make(map[string]bool)
	test := func(indexes []int) (bool, error) {
		key := subsetKey(indexes, len(units))
		if pass, ok := seen[key]; ok {
			return pass, nil
		}
		pass, err := oracle(pick(units, indexes))
		if err != nil {
			return false, err
		}
		seen[key] = pass
		return pass, nil
	}

	current, err := search(len(units), test)
	switch {
	case err == nil:
		return pick(units, current), true, nil
	case errors.Is(err, ErrBudget):
		return pick(units, current), false, nil
	}
	return nil, false, err
}

// search runs ddmin over the indexes 0..size-1. It returns the smallest
// passing index set it reached and the error that stopped it early, if any.
func search(size int, test func(indexes []int) (bool, error)) ([]int, error) {
	current := make([]int, size)
	for i := range current {
		current[i] = i
	}

	n := 2 // chunks the current candidate is split into; never more than its length
reduce:
	for len(current) >= 2 {
		bounds := func(chunk int) (lo, hi int) {
			return chunk * len(current) / n, (chunk + 1) * len(current) / n
		}
		for chunk := range n {
			lo, hi := bounds(chunk)
			pass, err := test(current[lo:hi])
			if err != nil {
				return current, err
			}
			if pass {
				current, n = current[lo:hi], 2
				continue reduce
			}
		}
		for chunk := range n {
			lo, hi := bounds(chunk)
			rest := slices.Concat(current[:lo], current[hi:])
			pass, err := test(rest)
			if err != nil {
				return current, err
			}
			if pass {
				current, n = rest, max(n-1, 2)
				continue reduce
			}
		}
		if n == len(current) {
			// Every unit was just tested alone and removed alone.
			break
		}
		n = min(2*n, len(current))
	}
	return current, nil
}

// pick returns the units at the given indexes.
func pick[T any](units []T, indexes []int) []T {
	out := make([]T, len(indexes))
	for i, u := range indexes {
		out[i] = units[u]
	}
	return out
}

// subsetKey identifies a set of indexes below size, as a bitmap.
func subsetKey(indexes []int, size int) string {
	bits := make([]byte, (size+7)/8)
	for _, i := range indexes {
		bits[i/8] |= 1 << (i % 8)
	}
	return string(bits)
}
