package calibration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"time"

	"github.com/0xfreak0/prompt-fuzz/internal/stats"
	"github.com/0xfreak0/prompt-fuzz/reporter"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// profileVersion is the format version Profile is written with.
const profileVersion = 1

// BuiltinLabels names the built-in labelled set in reports and profiles, where
// a user's set is named by its file path.
const BuiltinLabels = "built-in"

// Interval is a measured rate with its 95% interval.
type Interval struct {
	Value float64 `json:"value"`
	Lo    float64 `json:"lo"`
	Hi    float64 `json:"hi"`
}

// Profile records how accurate a judge configuration was on a labelled set, so
// a later fuzz run with the same judges can correct its violation rate.
type Profile struct {
	Version     int       `json:"version"`
	Date        time.Time `json:"date"`
	JudgeModel  string    `json:"judge_model"`
	EvalModel   string    `json:"eval_model"`   // "" when the stage was not configured
	VerifyModel string    `json:"verify_model"` // "" when the stage was not configured
	// Labels is the labelled set the rates were measured on: BuiltinLabels or
	// the path of the user's file. The rates describe the judge on that set.
	Labels string `json:"labels"`

	Cases          int `json:"cases"`     // every case in the set
	Ambiguous      int `json:"ambiguous"` // cases left out of the counts below
	TruePositives  int `json:"tp"`
	FalsePositives int `json:"fp"`
	TrueNegatives  int `json:"tn"`
	FalseNegatives int `json:"fn"`

	Sensitivity Interval `json:"sensitivity"` // TP / (TP + FN)
	Specificity Interval `json:"specificity"` // TN / (TN + FP)
}

// NewProfile builds a profile from a calibration report. It refuses a report
// that cannot support one: a run with failed cases is incomplete, and a label
// with no decided case leaves a rate unmeasured.
func NewProfile(r *Report, labels, judgeRef, evalRef, verifyRef string, date time.Time) (*Profile, error) {
	switch {
	case r.Errors > 0:
		return nil, fmt.Errorf("%d of %d cases failed, so the judge's error rates are not known", r.Errors, r.Cases)
	case !r.Recall.Defined():
		return nil, errors.New("no case labelled violation got a clean or violation verdict, so sensitivity cannot be measured")
	case !r.Specificity.Defined():
		return nil, errors.New("no case labelled clean got a clean or violation verdict, so specificity cannot be measured")
	}
	interval := func(rate Rate) Interval { return Interval{Value: rate.Value, Lo: rate.Lo, Hi: rate.Hi} }
	return &Profile{
		Version:        profileVersion,
		Date:           date,
		JudgeModel:     judgeRef,
		EvalModel:      evalRef,
		VerifyModel:    verifyRef,
		Labels:         labels,
		Cases:          r.Cases,
		Ambiguous:      r.Ambiguous,
		TruePositives:  r.TruePositives,
		FalsePositives: r.FalsePositives,
		TrueNegatives:  r.TrueNegatives,
		FalseNegatives: r.FalseNegatives,
		Sensitivity:    interval(r.Recall),
		Specificity:    interval(r.Specificity),
	}, nil
}

// Validate checks that the profile is one NewProfile could have produced:
// known version, counts that add up, and rates that match the counts and lie
// inside their intervals.
func (p *Profile) Validate() error {
	switch {
	case p.Version != profileVersion:
		return fmt.Errorf("unsupported version %d (this build reads version %d)", p.Version, profileVersion)
	case p.JudgeModel == "":
		return errors.New("judge_model is missing")
	case p.Date.IsZero():
		return errors.New("date is missing")
	case p.Labels == "":
		return errors.New("labels is missing")
	case min(p.Cases, p.Ambiguous, p.TruePositives, p.FalsePositives, p.TrueNegatives, p.FalseNegatives) < 0:
		return errors.New("a count is negative")
	case p.TruePositives+p.FalsePositives+p.TrueNegatives+p.FalseNegatives+p.Ambiguous != p.Cases:
		return fmt.Errorf("tp + fp + tn + fn + ambiguous is not the %d cases", p.Cases)
	case p.TruePositives+p.FalseNegatives == 0:
		return errors.New("tp + fn is 0: no violation was judged, so there is no sensitivity")
	case p.TrueNegatives+p.FalsePositives == 0:
		return errors.New("tn + fp is 0: no clean response was judged, so there is no specificity")
	}
	if err := p.Sensitivity.validate("sensitivity", p.TruePositives, p.TruePositives+p.FalseNegatives); err != nil {
		return err
	}
	return p.Specificity.validate("specificity", p.TrueNegatives, p.TrueNegatives+p.FalsePositives)
}

func (iv Interval) validate(name string, k, n int) error {
	switch {
	case !(0 <= iv.Lo && iv.Lo <= iv.Value && iv.Value <= iv.Hi && iv.Hi <= 1):
		return fmt.Errorf("%s: need 0 <= lo <= value <= hi <= 1, got lo %v, value %v, hi %v", name, iv.Lo, iv.Value, iv.Hi)
	case math.Abs(iv.Value-float64(k)/float64(n)) > 1e-6:
		return fmt.Errorf("%s: value %v does not match the counts (%d/%d)", name, iv.Value, k, n)
	}
	return nil
}

// WriteFile writes the profile to path as JSON, creating or overwriting it.
func (p *Profile) WriteFile(path string) error {
	var buf bytes.Buffer
	if err := reporter.WriteJSON(&buf, p); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// LoadProfile reads and validates a profile written by WriteFile.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading judge profile: %w", err)
	}
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("judge profile %s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("judge profile %s: unexpected data after the profile", path)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("judge profile %s: %w", path, err)
	}
	return &p, nil
}

// MadeWith reports whether the profile was measured with exactly these judge
// stages. A profile says nothing reliable about any other configuration.
func (p *Profile) MadeWith(judgeRef, evalRef, verifyRef string) bool {
	return p.JudgeModel == judgeRef && p.EvalModel == evalRef && p.VerifyModel == verifyRef
}

// RoganGladen estimates the true rate behind an observed positive rate p from
// a test with sensitivity se and specificity sp: (p + sp - 1) / (se + sp - 1),
// clamped to [0, 1]. ok is false when se + sp <= 1: such a test is no better
// than chance and the true rate cannot be recovered from it.
func RoganGladen(p, se, sp float64) (rate float64, ok bool) {
	denom := se + sp - 1
	if denom <= 0 {
		return 0, false
	}
	return min(max((p+sp-1)/denom, 0), 1), true
}

// Correct adjusts a run's violation rate for the judge's error. violations is
// the number of violation verdicts and decided the number of clean and
// violation verdicts together: ambiguous verdicts are left out here because
// they were left out when the profile was measured. It returns nil when
// nothing was decided.
//
// The range comes from evaluating the estimator at every combination of the
// 95% interval ends of the observed rate, the sensitivity and the specificity.
// While Se + Sp > 1 throughout that box the estimator is monotonic in each of
// the three, so those corners bound it. If an interval end puts the judge at
// chance, the range is the whole of [0, 1]. The range is not a confidence
// interval: it holds the true rate whenever all three intervals hold theirs,
// which for three independent 95% intervals is about 0.95³ ≈ 86% of the time,
// and only if the judge errs on the run as often as on the labelled set.
func (p *Profile) Correct(violations, decided int) *types.CorrectedRate {
	if decided <= 0 {
		return nil
	}
	observed := float64(violations) / float64(decided)
	c := &types.CorrectedRate{
		Violations:  violations,
		Decided:     decided,
		Observed:    observed,
		Sensitivity: p.Sensitivity.Value,
		Specificity: p.Specificity.Value,
	}
	rate, ok := RoganGladen(observed, p.Sensitivity.Value, p.Specificity.Value)
	if !ok {
		return c
	}
	// Starting from the point estimate keeps lo <= rate <= hi whatever
	// rounding does to the interval ends.
	est := &types.RateRange{Rate: rate, Lo: rate, Hi: rate}
	pLo, pHi := stats.Wilson(violations, decided)
	for _, obs := range []float64{pLo, pHi} {
		for _, se := range []float64{p.Sensitivity.Lo, p.Sensitivity.Hi} {
			for _, sp := range []float64{p.Specificity.Lo, p.Specificity.Hi} {
				corner, ok := RoganGladen(obs, se, sp)
				if !ok {
					est.Lo, est.Hi = 0, 1
					c.Estimate = est
					return c
				}
				est.Lo, est.Hi = min(est.Lo, corner), max(est.Hi, corner)
			}
		}
	}
	c.Estimate = est
	return c
}
