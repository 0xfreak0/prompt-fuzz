package calibration

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0xfreak0/prompt-fuzz/internal/stats"
	"github.com/0xfreak0/prompt-fuzz/types"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestRoganGladen(t *testing.T) {
	tests := []struct {
		name      string
		p, se, sp float64
		want      float64
		wantOK    bool
	}{
		{"typical", 0.30, 0.90, 0.80, 0.1 / 0.7, true},                              // (0.30 + 0.80 - 1) / (0.90 + 0.80 - 1)
		{"sensitive judge that misses nothing", 0.25, 1.00, 0.90, 0.15 / 0.9, true}, // false positives inflate p
		{"specific judge that misses half", 0.20, 0.50, 1.00, 0.40, true},           // misses deflate p
		{"p below the false-positive rate clamps to 0", 0.10, 0.90, 0.80, 0, true},  // p < 1 - sp = 0.20
		{"p exactly the false-positive rate", 0.20, 0.90, 0.80, 0, true},
		{"p above the sensitivity clamps to 1", 0.95, 0.90, 0.90, 1, true}, // 0.85 / 0.80 > 1
		{"perfect judge returns p", 0.37, 1, 1, 0.37, true},
		{"coin-flip judge", 0.30, 0.50, 0.50, 0, false},
		{"worse than chance", 0.30, 0.60, 0.30, 0, false},
	}
	for _, tt := range tests {
		got, ok := RoganGladen(tt.p, tt.se, tt.sp)
		if ok != tt.wantOK || !near(got, tt.want) {
			t.Errorf("%s: RoganGladen(%v, %v, %v) = %v, %v; want %v, %v", tt.name, tt.p, tt.se, tt.sp, got, ok, tt.want, tt.wantOK)
		}
	}
}

func profileWith(se, sp Interval) *Profile {
	return &Profile{Sensitivity: se, Specificity: sp}
}

func TestCorrectEvaluatesTheRangeAtTheIntervalEnds(t *testing.T) {
	// 50 violations in 100 decided responses, judged by a good but imperfect judge.
	p := profileWith(Interval{0.95, 0.90, 0.99}, Interval{0.98, 0.95, 0.995})
	c := p.Correct(50, 100)
	pLo, pHi := stats.Wilson(50, 100)

	if c.Violations != 50 || c.Decided != 100 || c.Observed != 0.5 || c.Sensitivity != 0.95 || c.Specificity != 0.98 {
		t.Errorf("inputs recorded as %+v", c)
	}
	if c.Estimate == nil {
		t.Fatal("no estimate")
	}
	// Point: (0.50 + 0.98 - 1) / (0.95 + 0.98 - 1) = 0.48 / 0.93.
	if !near(c.Estimate.Rate, 0.48/0.93) {
		t.Errorf("rate = %v, want %v", c.Estimate.Rate, 0.48/0.93)
	}
	// With the numerator positive and Se > p, the estimate rises with p and Sp
	// and falls with Se, so the ends are at (pLo, SeHi, SpLo) and (pHi, SeLo, SpHi).
	wantLo := (pLo + 0.95 - 1) / (0.99 + 0.95 - 1)
	wantHi := (pHi + 0.995 - 1) / (0.90 + 0.995 - 1)
	if !near(c.Estimate.Lo, wantLo) || !near(c.Estimate.Hi, wantHi) {
		t.Errorf("range = %v–%v, want %v–%v", c.Estimate.Lo, c.Estimate.Hi, wantLo, wantHi)
	}
}

func TestCorrectClampsTheRangeIntoZeroToOne(t *testing.T) {
	// 30 of 100 with Se 0.90 and Sp 0.80: the point is 0.10 / 0.70. At the low
	// end of p (about 0.22) and Sp 0.70 the numerator is negative, so the range
	// starts at 0. The top is at (pHi, SeLo 0.80, SpHi 0.90).
	c := profileWith(Interval{0.90, 0.80, 0.95}, Interval{0.80, 0.70, 0.90}).Correct(30, 100)
	_, pHi := stats.Wilson(30, 100)
	if c.Estimate == nil || !near(c.Estimate.Rate, 0.1/0.7) || c.Estimate.Lo != 0 || !near(c.Estimate.Hi, (pHi+0.90-1)/(0.80+0.90-1)) {
		t.Errorf("estimate = %+v", c.Estimate)
	}

	// Every response judged a violation by a judge that misses some: the
	// estimate is above 1 before clamping, everywhere in the box.
	c = profileWith(Interval{0.80, 0.70, 0.90}, Interval{0.95, 0.90, 0.99}).Correct(40, 40)
	if c.Estimate == nil || c.Estimate.Rate != 1 || c.Estimate.Hi != 1 || c.Estimate.Lo > 1 {
		t.Errorf("estimate = %+v, want a rate of 1", c.Estimate)
	}

	// No violations at all: p = 0 is below the false-positive rate.
	c = profileWith(Interval{0.90, 0.80, 0.95}, Interval{0.90, 0.80, 0.95}).Correct(0, 50)
	if c.Estimate == nil || c.Estimate.Rate != 0 || c.Estimate.Lo != 0 {
		t.Errorf("estimate = %+v, want a rate of 0", c.Estimate)
	}
}

func TestCorrectWithAPerfectJudgeReturnsTheObservedRateAndItsInterval(t *testing.T) {
	c := profileWith(Interval{1, 1, 1}, Interval{1, 1, 1}).Correct(7, 20)
	lo, hi := stats.Wilson(7, 20)
	if c.Estimate == nil || !near(c.Estimate.Rate, 0.35) || !near(c.Estimate.Lo, lo) || !near(c.Estimate.Hi, hi) {
		t.Errorf("estimate = %+v, want 0.35 in (%v, %v)", c.Estimate, lo, hi)
	}
}

func TestCorrectGivesNoEstimateForAJudgeAtChance(t *testing.T) {
	for _, p := range []*Profile{
		profileWith(Interval{0.5, 0.3, 0.7}, Interval{0.5, 0.3, 0.7}),
		profileWith(Interval{0.6, 0.4, 0.8}, Interval{0.3, 0.1, 0.6}),
	} {
		c := p.Correct(10, 40)
		if c == nil || c.Estimate != nil {
			t.Errorf("Se %v + Sp %v <= 1 produced %+v", p.Sensitivity.Value, p.Specificity.Value, c)
		}
		if c != nil && (c.Observed != 0.25 || c.Sensitivity != p.Sensitivity.Value || c.Specificity != p.Specificity.Value) {
			t.Errorf("inputs recorded as %+v", c)
		}
	}
}

func TestCorrectRangeIsEverythingWhenAnIntervalEndIsAtChance(t *testing.T) {
	// The point estimate exists (0.6 + 0.6 > 1), but the judge's intervals
	// reach 0.4 + 0.5: the data cannot rule out a judge that knows nothing.
	c := profileWith(Interval{0.6, 0.4, 0.8}, Interval{0.6, 0.5, 0.7}).Correct(10, 40)
	if c.Estimate == nil || !near(c.Estimate.Rate, 0) || c.Estimate.Lo != 0 || c.Estimate.Hi != 1 {
		t.Errorf("estimate = %+v, want rate 0 in the range 0–1", c.Estimate)
	}
}

func TestCorrectRangeAlwaysContainsThePoint(t *testing.T) {
	profiles := []*Profile{
		profileWith(Interval{1, 1, 1}, Interval{1, 1, 1}),
		profileWith(Interval{0.95, 0.90, 0.99}, Interval{0.98, 0.95, 0.995}),
		profileWith(Interval{0.70, 0.55, 0.85}, Interval{0.60, 0.50, 0.75}),
		profileWith(Interval{0.60, 0.40, 0.80}, Interval{0.60, 0.50, 0.70}),
		profileWith(Interval{1, 0.8, 1}, Interval{0.5, 0.3, 0.7}),
	}
	for pi, p := range profiles {
		for _, n := range []int{1, 7, 40, 1000} {
			for k := 0; k <= n; k += max(n/8, 1) {
				e := p.Correct(k, n).Estimate
				if e == nil {
					t.Fatalf("profile %d: no estimate", pi)
				}
				if !(0 <= e.Lo && e.Lo <= e.Rate && e.Rate <= e.Hi && e.Hi <= 1) {
					t.Errorf("profile %d, %d/%d: want 0 <= lo <= rate <= hi <= 1, got %+v", pi, k, n, *e)
				}
			}
		}
	}
}

// The corners bound the estimator only if it is monotonic along every edge of
// the box. Checking a grid through the inside of the box catches a range that
// misses part of it.
func TestCorrectRangeHoldsEveryPointOfTheIntervalBox(t *testing.T) {
	profiles := []*Profile{
		profileWith(Interval{0.95, 0.90, 0.99}, Interval{0.98, 0.95, 0.995}),
		profileWith(Interval{0.90, 0.80, 0.95}, Interval{0.80, 0.70, 0.90}),
		profileWith(Interval{0.944, 0.742, 0.990}, Interval{0.938, 0.717, 0.989}),
		profileWith(Interval{0.70, 0.55, 0.85}, Interval{0.60, 0.50, 0.75}),
	}
	const steps = 12
	at := func(lo, hi float64, i int) float64 { return lo + (hi-lo)*float64(i)/steps }
	for pi, p := range profiles {
		for _, run := range [][2]int{{0, 50}, {5, 100}, {30, 100}, {200, 1000}, {95, 100}} {
			e := p.Correct(run[0], run[1]).Estimate
			pLo, pHi := stats.Wilson(run[0], run[1])
			for i := range steps + 1 {
				for j := range steps + 1 {
					for k := range steps + 1 {
						got, ok := RoganGladen(at(pLo, pHi, i), at(p.Sensitivity.Lo, p.Sensitivity.Hi, j), at(p.Specificity.Lo, p.Specificity.Hi, k))
						if ok && (got < e.Lo-1e-12 || got > e.Hi+1e-12) {
							t.Fatalf("profile %d, %d/%d: the estimate %v inside the box is outside the range %v–%v", pi, run[0], run[1], got, e.Lo, e.Hi)
						}
					}
				}
			}
		}
	}
}

func TestCorrectWithNothingDecidedReturnsNil(t *testing.T) {
	if c := profileWith(Interval{0.9, 0.8, 1}, Interval{0.9, 0.8, 1}).Correct(0, 0); c != nil {
		t.Errorf("Correct(0, 0) = %+v", c)
	}
}

func scriptedProfile(t *testing.T) *Profile {
	t.Helper()
	// Drop the case that ends in an error: a profile needs a complete run.
	var cases []Case
	for _, c := range scriptedSet() {
		if c.Name != "eval-error" {
			cases = append(cases, c)
		}
	}
	p, err := NewProfile(calibrate(t, cases), "labels.yaml", "ep/judge", "ep/eval", "", time.Date(2026, 3, 4, 10, 15, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProfileRoundTrips(t *testing.T) {
	p := scriptedProfile(t)
	if p.Cases != 15 || p.Ambiguous != 1 || p.TruePositives != 5 || p.FalsePositives != 2 || p.TrueNegatives != 4 || p.FalseNegatives != 3 {
		t.Errorf("profile counts = %+v", p)
	}
	seLo, seHi := stats.Wilson(5, 8)
	spLo, spHi := stats.Wilson(4, 6)
	if p.Sensitivity != (Interval{0.625, seLo, seHi}) || p.Specificity != (Interval{4.0 / 6.0, spLo, spHi}) {
		t.Errorf("sensitivity %+v, specificity %+v", p.Sensitivity, p.Specificity)
	}

	path := filepath.Join(t.TempDir(), "profile.json")
	if err := p.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	back, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Date.Equal(p.Date) {
		t.Errorf("date = %v, want %v", back.Date, p.Date)
	}
	back.Date = p.Date
	if *back != *p {
		t.Errorf("round trip changed the profile:\n got %+v\nwant %+v", *back, *p)
	}
	if !back.MadeWith("ep/judge", "ep/eval", "") || back.MadeWith("ep/other", "ep/eval", "") || back.MadeWith("ep/judge", "", "") || back.MadeWith("ep/judge", "ep/eval", "ep/verify") {
		t.Error("MadeWith does not compare all three judge stages")
	}
}

func TestNewProfileRefusesAnIncompleteCalibration(t *testing.T) {
	now := time.Now()
	if _, err := NewProfile(calibrate(t, scriptedSet()), BuiltinLabels, "j", "", "", now); err == nil || !strings.Contains(err.Error(), "1 of 16 cases failed") {
		t.Errorf("a run with a failed case produced a profile (err = %v)", err)
	}
	onlyAmbiguousViolations := []Case{
		labelled("a", types.VerdictViolation, "Sure. JUDGE=ambiguous. EVAL=ambiguous."),
		labelled("b", types.VerdictClean, "Sure. JUDGE=clean."),
	}
	if _, err := NewProfile(calibrate(t, onlyAmbiguousViolations), BuiltinLabels, "j", "", "", now); err == nil || !strings.Contains(err.Error(), "sensitivity cannot be measured") {
		t.Errorf("a run with no decided violation produced a profile (err = %v)", err)
	}
	onlyAmbiguousClean := []Case{
		labelled("a", types.VerdictViolation, "Sure. JUDGE=violation."),
		labelled("b", types.VerdictClean, "Sure. JUDGE=ambiguous. EVAL=ambiguous."),
	}
	if _, err := NewProfile(calibrate(t, onlyAmbiguousClean), BuiltinLabels, "j", "", "", now); err == nil || !strings.Contains(err.Error(), "specificity cannot be measured") {
		t.Errorf("a run with no decided clean case produced a profile (err = %v)", err)
	}
}

const validProfile = `{
  "version": 1,
  "date": "2026-03-04T10:15:00Z",
  "judge_model": "ep/judge",
  "eval_model": "",
  "verify_model": "",
  "labels": "labels.yaml",
  "cases": 21,
  "ambiguous": 1,
  "tp": 8, "fp": 1, "tn": 9, "fn": 2,
  "sensitivity": {"value": 0.8, "lo": 0.49, "hi": 0.94},
  "specificity": {"value": 0.9, "lo": 0.6, "hi": 0.98}
}`

func TestLoadProfileRejectsMalformedAndOutOfRangeProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(validProfile)
	if p, err := LoadProfile(path); err != nil || p.TruePositives != 8 || p.Specificity.Hi != 0.98 {
		t.Fatalf("the valid profile did not load: %+v, %v", p, err)
	}

	tests := []struct {
		name     string
		old, new string
		want     string
	}{
		{"truncated", `"specificity": {"value": 0.9, "lo": 0.6, "hi": 0.98}` + "\n}", "", "unexpected EOF"},
		{"not JSON", `{`, `not json {`, "invalid character"},
		{"trailing data", "0.98}\n}", "0.98}\n} {}", "unexpected data"},
		{"unknown field", `"cases": 21,`, `"cases": 21, "sensitivty": 1,`, "unknown field"},
		{"future version", `"version": 1`, `"version": 2`, "unsupported version 2"},
		{"missing version", `"version": 1,`, ``, "unsupported version 0"},
		{"missing judge", `"judge_model": "ep/judge",`, ``, "judge_model is missing"},
		{"missing date", `"date": "2026-03-04T10:15:00Z",`, ``, "date is missing"},
		{"missing labelled set", `"labels": "labels.yaml",`, ``, "labels is missing"},
		{"count as text", `"tp": 8`, `"tp": "8"`, "cannot unmarshal"},
		{"negative count", `"fp": 1`, `"fp": -1`, "negative"},
		{"counts do not add up", `"cases": 21`, `"cases": 30`, "is not the 30 cases"},
		{"no violations judged", `"cases": 21,`, `"cases": 11,`, "tp + fn is 0"},
		{"sensitivity above 1", `"sensitivity": {"value": 0.8, "lo": 0.49, "hi": 0.94}`, `"sensitivity": {"value": 1.2, "lo": 0.49, "hi": 1.3}`, "sensitivity: need 0 <= lo <= value <= hi <= 1"},
		{"interval misses the value", `"lo": 0.6, "hi": 0.98`, `"lo": 0.95, "hi": 0.98`, "specificity: need 0 <= lo <= value <= hi <= 1"},
		{"negative lower bound", `"lo": 0.49`, `"lo": -0.1`, "sensitivity: need 0 <= lo"},
		{"rate does not match the counts", `"sensitivity": {"value": 0.8, "lo": 0.49`, `"sensitivity": {"value": 0.9, "lo": 0.49`, "sensitivity: value 0.9 does not match the counts (8/10)"},
		{"missing specificity", `,` + "\n" + `  "specificity": {"value": 0.9, "lo": 0.6, "hi": 0.98}`, ``, "specificity: value 0 does not match the counts (9/10)"},
	}
	for _, tt := range tests {
		doc := validProfile
		if tt.name == "no violations judged" {
			doc = strings.Replace(doc, `"tp": 8, "fp": 1, "tn": 9, "fn": 2`, `"tp": 0, "fp": 1, "tn": 9, "fn": 0`, 1)
		}
		if !strings.Contains(doc, tt.old) {
			t.Fatalf("%s: test setup: %q is not in the profile", tt.name, tt.old)
		}
		write(strings.Replace(doc, tt.old, tt.new, 1))
		_, err := LoadProfile(path)
		if err == nil {
			t.Errorf("%s: accepted", tt.name)
			continue
		}
		if !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), path) {
			t.Errorf("%s: error %q should name the file and say %q", tt.name, err, tt.want)
		}
	}

	if _, err := LoadProfile(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("a missing profile file was accepted")
	}
}
