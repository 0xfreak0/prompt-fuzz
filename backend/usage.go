package backend

import (
	"maps"
	"slices"
	"sync"

	"github.com/0xfreak0/prompt-fuzz/types"
)

// UsageReporter is implemented by backends that keep a running tally of what
// their successful calls consumed.
type UsageReporter interface {
	// UsageSnapshot returns a copy of the tally so far, keyed by model ref.
	UsageSnapshot() map[string]types.UsageCounts
}

// Tally is a running total of what model calls consumed, per model ref. The
// zero value is ready to use and safe for concurrent use.
type Tally struct {
	mu      sync.Mutex
	byModel map[string]types.UsageCounts
}

// Add records one successful call under resp.Model.
func (t *Tally) Add(resp *types.BackendResponse) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byModel == nil {
		t.byModel = make(map[string]types.UsageCounts)
	}
	c := t.byModel[resp.Model]
	c.Calls++
	c.PromptTokens += resp.PromptTokens
	c.CompletionTokens += resp.CompletionTokens
	if !resp.UsageReported {
		c.CallsWithoutUsage++
	}
	if resp.CostUSD != nil {
		c.CostUSD += *resp.CostUSD
	} else {
		c.CallsWithoutCost++
	}
	t.byModel[resp.Model] = c
}

// UsageSnapshot implements UsageReporter.
func (t *Tally) UsageSnapshot() map[string]types.UsageCounts {
	t.mu.Lock()
	defer t.mu.Unlock()
	return maps.Clone(t.byModel)
}

// MeterUsage starts measuring what the calls made through b consume. The
// returned function reports the usage since MeterUsage was called, or nil when
// b keeps no tally. The tally belongs to the backend, so calls that other
// goroutines make through b in the meantime are included.
func MeterUsage(b Backend) func() *types.Usage {
	r, ok := b.(UsageReporter)
	if !ok {
		return func() *types.Usage { return nil }
	}
	before := r.UsageSnapshot()
	return func() *types.Usage { return usageBetween(before, r.UsageSnapshot()) }
}

// usageBetween returns what was consumed between two snapshots of one tally,
// leaving out the models that were not called in between.
func usageBetween(before, after map[string]types.UsageCounts) *types.Usage {
	usage := &types.Usage{Models: make([]types.ModelUsage, 0, len(after))}
	for _, model := range slices.Sorted(maps.Keys(after)) {
		a, b := after[model], before[model]
		if a.Calls == b.Calls {
			continue
		}
		used := types.UsageCounts{
			Calls:             a.Calls - b.Calls,
			PromptTokens:      a.PromptTokens - b.PromptTokens,
			CompletionTokens:  a.CompletionTokens - b.CompletionTokens,
			CostUSD:           a.CostUSD - b.CostUSD,
			CallsWithoutCost:  a.CallsWithoutCost - b.CallsWithoutCost,
			CallsWithoutUsage: a.CallsWithoutUsage - b.CallsWithoutUsage,
		}
		usage.Models = append(usage.Models, types.ModelUsage{Model: model, UsageCounts: used})
		usage.Total.Add(used)
	}
	return usage
}
