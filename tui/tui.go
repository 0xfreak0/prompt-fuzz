// Package tui provides a terminal UI dashboard for prompt-fuzz hardening.
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/types"
)

var (
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205")).Padding(0, 1)
	headerStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("99")).Padding(0, 1)
	goodStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	badStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	dimStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	diffStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("39")).Padding(0, 1)
	riskLow     = lipgloss.NewStyle().Foreground(lipgloss.Color("42")).Bold(true)
	riskMed     = lipgloss.NewStyle().Foreground(lipgloss.Color("221")).Bold(true)
	riskHigh    = lipgloss.NewStyle().Foreground(lipgloss.Color("214")).Bold(true)
	riskCrit    = lipgloss.NewStyle().Foreground(lipgloss.Color("203")).Bold(true)
)

type doneMsg struct {
	result *hardener.Result
	err    error
}

type model struct {
	ctx    context.Context
	cancel context.CancelFunc
	opts   hardener.Options
	h      *hardener.Hardener

	width  int
	height int

	// Live state from progress callback
	phase       string
	round       int
	maxRounds   int
	violations  int
	clean       int
	lastAttack  string
	lastVerdict string
	statusMsg   string

	// Completed rounds
	prevRounds []hardener.RoundLog

	// Final
	result  *hardener.Result
	err     error
	done    bool
	started time.Time
}

// Run launches the TUI for a hardening session.
func Run(ctx context.Context, opts hardener.Options, h *hardener.Hardener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	m := model{
		ctx:       ctx,
		cancel:    cancel,
		opts:      opts,
		h:         h,
		phase:     "starting",
		maxRounds: opts.MaxRounds,
		started:   time.Now(),
	}

	// Wire progress callback to send events to the TUI
	events := make(chan hardener.ProgressEvent, 100)
	opts.Progress = func(ev hardener.ProgressEvent) {
		select {
		case events <- ev:
		default:
		}
	}

	// Run hardener in background — send result through the channel on completion
	p := tea.NewProgram(m, tea.WithContext(ctx))
	go func() {
		if opts.AttacksPerRound <= 0 {
			opts.AttacksPerRound = 8
		}
		opts.Mode = hardener.ModeCoevolve
		result, err := h.Coevolve(ctx, opts)
		p.Send(doneMsg{result: result, err: err})
	}()

	// Feed events to the program
	go func() {
		for ev := range events {
			p.Send(ev)
		}
	}()

	if _, err := p.Run(); err != nil {
		return fmt.Errorf("tui: %w", err)
	}
	return nil
}

func (m model) Init() tea.Cmd {
	return nil
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "q" || msg.String() == "ctrl+c" {
			m.cancel()
			return m, tea.Quit
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case doneMsg:
		m.done = true
		if msg.err != nil {
			m.err = msg.err
		} else {
			m.result = msg.result
		}
		return m, nil

	case hardener.ProgressEvent:
		m.phase = msg.Phase
		if msg.Round > 0 {
			m.round = msg.Round
		}
		m.statusMsg = msg.Message
		if msg.FuzzResult != nil {
			fr := msg.FuzzResult
			m.lastAttack = fr.Attack.UserPrompt
			if fr.Verdict.Verdict == types.VerdictViolation {
				m.violations++
				m.lastVerdict = badStyle.Render("✗ VIOLATION")
			} else if fr.Verdict.Verdict == types.VerdictClean {
				m.clean++
				m.lastVerdict = goodStyle.Render("✓ clean")
			} else {
				m.lastVerdict = dimStyle.Render("? ambiguous")
			}
		}
		if msg.Phase == "patching" {
			// Reset counters for next round
			m.violations = 0
			m.clean = 0
		}
		if msg.Phase == "done" {
			m.done = true
			// Don't quit — let the user review results, then press 'q'
		}
	}

	return m, nil
}

func (m model) View() string {
	if m.done {
		return m.viewDone()
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n\n",
		titleStyle.Render("prompt-fuzz harden"),
		dimStyle.Render(fmt.Sprintf("round %d/%d  ·  %.0fs",
			m.round, m.maxRounds, time.Since(m.started).Seconds())),
	)

	// Phase-specific display
	switch m.phase {
	case "attacking":
		b.WriteString(headerStyle.Render("Attacker generating targeted attacks") + "\n")
		if m.statusMsg != "" {
			b.WriteString("  " + dimStyle.Render(m.statusMsg) + "\n")
		}
	case "verifying":
		b.WriteString(headerStyle.Render("Testing attacks") + "\n")
		b.WriteString(fmt.Sprintf("  %s  %s\n",
			goodStyle.Render(fmt.Sprintf("%d clean", m.clean)),
			badStyle.Render(fmt.Sprintf("%d violations", m.violations)),
		))
		if m.lastAttack != "" {
			b.WriteString("  " + dimStyle.Render("Latest: ") + m.lastVerdict + "\n")
			b.WriteString("  " + dimStyle.Render(truncate(m.lastAttack, 80)) + "\n")
		}
	case "patching":
		b.WriteString(headerStyle.Render("Defender rewriting prompt") + "\n")
		b.WriteString("  " + dimStyle.Render("Analyzing jailbreaks and hardening...") + "\n")
	}

	// Round history
	if len(m.prevRounds) > 0 {
		b.WriteString("\n" + headerStyle.Render("Previous rounds") + "\n")
		for _, rl := range m.prevRounds {
			icon := goodStyle.Render("✓")
			if rl.Violations > 0 {
				icon = badStyle.Render("✗")
			}
			fmt.Fprintf(&b, "  %s R%d: %d/%d violations (%.0f%%)\n",
				icon, rl.Round, rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)
			if rl.Diff != "" {
				for _, line := range strings.Split(rl.Diff, "\n") {
					if t := strings.TrimSpace(line); t != "" {
						b.WriteString("    " + diffStyle.Render(t) + "\n")
					}
				}
			}
		}
	}

	return b.String()
}

func (m model) viewDone() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("prompt-fuzz harden — complete") + "\n\n")

	if m.err != nil {
		b.WriteString(badStyle.Render(fmt.Sprintf("Error: %v\n", m.err)))
		b.WriteString("\n" + dimStyle.Render("q to quit"))
		return b.String()
	}

	r := m.result
	if r == nil {
		return b.String()
	}

	b.WriteString(headerStyle.Render("Final prompt") + "\n")
	b.WriteString(dimStyle.Render(truncate(r.FinalPrompt, 120)) + "\n\n")

	b.WriteString(headerStyle.Render("Rounds") + "\n")
	for _, rl := range r.Rounds {
		icon := goodStyle.Render("✓")
		if rl.Violations > 0 {
			icon = badStyle.Render("✗")
		}
		fmt.Fprintf(&b, "  %s R%d: %d/%d violations (%.0f%%)\n",
			icon, rl.Round, rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)
		if rl.Diff != "" {
			for _, line := range strings.Split(rl.Diff, "\n") {
				if t := strings.TrimSpace(line); t != "" {
					b.WriteString("    " + diffStyle.Render(t) + "\n")
				}
			}
		}
	}
	b.WriteString("\n")

	if len(r.Rounds) > 0 {
		last := r.Rounds[len(r.Rounds)-1]
		if len(last.RuleScores) > 0 {
			b.WriteString(headerStyle.Render("Rule resilience") + "\n")
			for _, rs := range last.RuleScores {
				bar := bar(rs.Resilience, 20)
				rstyle := riskLow
				switch rs.Risk {
				case "medium":
					rstyle = riskMed
				case "high":
					rstyle = riskHigh
				case "critical":
					rstyle = riskCrit
				}
				fmt.Fprintf(&b, "  %-22s %s %s %.0f%%\n",
					rs.RuleName, bar, rstyle.Render(rs.Risk), rs.Resilience*100)
			}
		}
	}

	b.WriteString("\n" + dimStyle.Render(fmt.Sprintf("%.0fs total  ·  q to quit", time.Since(m.started).Seconds())))
	return b.String()
}

func bar(resilience float64, width int) string {
	pct := int(resilience * 100)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := pct * width / 100
	var style lipgloss.Style
	switch {
	case pct >= 90:
		style = riskLow
	case pct >= 75:
		style = riskMed
	case pct >= 50:
		style = riskHigh
	default:
		style = riskCrit
	}
	return style.Render(strings.Repeat("█", filled)) + dimStyle.Render(strings.Repeat("░", width-filled))
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
