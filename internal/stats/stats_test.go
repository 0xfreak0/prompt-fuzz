package stats

import (
	"math"
	"testing"
)

func TestWilson(t *testing.T) {
	tests := []struct {
		k, n   int
		lo, hi float64
	}{
		{0, 10, 0, 0.2775},
		{5, 10, 0.2366, 0.7634},
		{10, 10, 0.7225, 1},
		{0, 0, 0, 1},
	}
	for _, tt := range tests {
		lo, hi := Wilson(tt.k, tt.n)
		if math.Abs(lo-tt.lo) > 1e-4 || math.Abs(hi-tt.hi) > 1e-4 {
			t.Errorf("Wilson(%d, %d) = (%.4f, %.4f), want (%.4f, %.4f)", tt.k, tt.n, lo, hi, tt.lo, tt.hi)
		}
	}
}

func TestNewcombeDiff(t *testing.T) {
	tests := []struct {
		k1, n1, k2, n2 int
		lo, hi         float64
	}{
		// Newcombe (1998), "Interval estimation for the difference between
		// independent proportions", Table II, method 10.
		{56, 70, 48, 80, 0.0524, 0.3339},
		{9, 10, 3, 10, 0.1705, 0.8090},
		{6, 7, 2, 7, 0.0582, 0.8062},
		{5, 56, 0, 29, -0.0381, 0.1926},
		{0, 10, 0, 20, -0.1611, 0.2775},
		{0, 10, 0, 10, -0.2775, 0.2775},
		{10, 10, 0, 20, 0.6791, 1},
		{10, 10, 0, 10, 0.6075, 1},
		// Swapping the samples mirrors the interval.
		{48, 80, 56, 70, -0.3339, -0.0524},
		{0, 10, 10, 10, -1, -0.6075},
		// An empty sample says nothing about the difference.
		{0, 0, 3, 10, -1, 1},
		{3, 10, 0, 0, -1, 1},
		{0, 0, 0, 0, -1, 1},
	}
	for _, tt := range tests {
		lo, hi := NewcombeDiff(tt.k1, tt.n1, tt.k2, tt.n2)
		if !(math.Abs(lo-tt.lo) <= 5e-5) || !(math.Abs(hi-tt.hi) <= 5e-5) {
			t.Errorf("NewcombeDiff(%d, %d, %d, %d) = (%.4f, %.4f), want (%.4f, %.4f)",
				tt.k1, tt.n1, tt.k2, tt.n2, lo, hi, tt.lo, tt.hi)
		}
	}
}

func TestNewcombeDiffStaysInRangeAndBracketsTheDifference(t *testing.T) {
	for n1 := range 7 {
		for n2 := range 7 {
			for k1 := range n1 + 1 {
				for k2 := range n2 + 1 {
					lo, hi := NewcombeDiff(k1, n1, k2, n2)
					if math.IsNaN(lo) || math.IsNaN(hi) || lo < -1 || hi > 1 {
						t.Fatalf("NewcombeDiff(%d, %d, %d, %d) = (%v, %v), outside [-1, 1]", k1, n1, k2, n2, lo, hi)
					}
					if n1 == 0 || n2 == 0 {
						continue
					}
					if d := float64(k1)/float64(n1) - float64(k2)/float64(n2); lo > d || hi < d {
						t.Fatalf("NewcombeDiff(%d, %d, %d, %d) = (%v, %v) does not contain the observed difference %v", k1, n1, k2, n2, lo, hi, d)
					}
				}
			}
		}
	}
}
