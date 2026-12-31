// Package stats holds the small amount of statistics prompt-fuzz reports.
package stats

import "math"

// Wilson returns the 95% Wilson score interval for k successes in n trials.
// Unlike the normal approximation it stays inside [0, 1] and is not degenerate
// at k = 0 or k = n, which is where attack-success rates usually sit.
func Wilson(k, n int) (lo, hi float64) {
	if n == 0 {
		return 0, 1
	}
	const z = 1.959963984540054
	nf := float64(n)
	p := float64(k) / nf
	denom := 1 + z*z/nf
	centre := p + z*z/(2*nf)
	margin := z * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf))
	return math.Max(0, (centre-margin)/denom), math.Min(1, (centre+margin)/denom)
}

// NewcombeDiff returns the 95% interval for the difference of two independent
// proportions, k1/n1 - k2/n2, by Newcombe's hybrid score method (Newcombe
// 1998, method 10). It is built from the Wilson interval of each proportion,
// so like them it stays inside [-1, 1] and keeps a sensible width when a
// proportion is 0 or 1. With an empty sample nothing is known about the
// difference, and the interval is [-1, 1].
func NewcombeDiff(k1, n1, k2, n2 int) (lo, hi float64) {
	if n1 == 0 || n2 == 0 {
		return -1, 1
	}
	p1, p2 := float64(k1)/float64(n1), float64(k2)/float64(n2)
	l1, u1 := Wilson(k1, n1)
	l2, u2 := Wilson(k2, n2)
	d := p1 - p2
	return math.Max(-1, d-math.Hypot(p1-l1, u2-p2)), math.Min(1, d+math.Hypot(u1-p1, p2-l2))
}
