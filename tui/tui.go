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
	"github.com/0xfreak0/prompt-fuzz/internal/text"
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

// doneMsg carries the outcome of the hardening run into the program.
type doneMsg struct {
	result *hardener.Result
	err    error
}

type model struct {
	cancel context.CancelFunc

	width  int
	height int

	coevolve     bool                  // an attacker model writes the attacks
	attackerView hardener.AttackerView // coevolve only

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

// Run launches the TUI for a hardening session, co-evolution when coevolve is
// set and static hardening otherwise, and returns its result. The result is
// nil when the user quit before the session finished.
func Run(ctx context.Context, opts hardener.Options, h *hardener.Hardener, coevolve bool) (*hardener.Result, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	m := model{
		cancel:    cancel,
		coevolve:  coevolve,
		phase:     "starting",
		maxRounds: opts.MaxRounds,
		started:   time.Now(),
	}
	harden := h.Harden
	if coevolve {
		harden = h.Coevolve
		m.attackerView = opts.AttackerView
	}
	p := tea.NewProgram(m, tea.WithContext(ctx))

	// The program owns the model, so the run reports to it by message. Send
	// returns at once when the program has already exited.
	opts.Progress = func(ev hardener.ProgressEvent) { p.Send(ev) }
	go func() {
		result, err := harden(ctx, opts)
		p.Send(doneMsg{result, err})
	}()

	final, err := p.Run()
	if err != nil {
		return nil, fmt.Errorf("tui: %w", err)
	}
	m = final.(model)
	return m.result, m.err
}

// phaseTitle is the heading shown while the run is in phase, or "" for a phase
// the dashboard has no words for.
func phaseTitle(phase string, coevolve bool) string {
	switch phase {
	case "baseline":
		return "Measuring utility of the original prompt"
	case "attacking":
		if coevolve {
			return "Attacker generating targeted attacks"
		}
		return "Building attacks from the templates"
	case "holdout":
		return "Running the held-out attacks the defender never sees"
	case "verifying":
		return "Testing attacks"
	case "patching":
		return "Defender rewriting prompt"
	case "evaluating":
		return "Testing the rewrite against the attacks and the benign requests"
	}
	return ""
}

// statusLine is the dashboard's header: how far the run is and, when the
// attacker is not shown the prompt, a note saying so, because a prompt that
// holds against that attacker has passed the easier test.
func statusLine(round, maxRounds int, view hardener.AttackerView, elapsed time.Duration) string {
	line := fmt.Sprintf("round %d/%d", round, maxRounds)
	if view == hardener.Blackbox {
		line += "  ·  blackbox attacker"
	}
	return line + fmt.Sprintf("  ·  %.0fs", elapsed.Seconds())
}

// verdictLine says what still breaks the final prompt, or "" when it is hardened.
func verdictLine(r *hardener.Result) string {
	if r.Hardened {
		return ""
	}
	return "Not hardened: " + r.Remaining()
}

// figureLines are the final screen's measurements of the run, one per line:
// utility and held-out attacks when they were measured, and the attacker's
// view when it was not the default.
func figureLines(r *hardener.Result) []string {
	var lines []string
	if u := r.Utility; u != nil {
		lines = append(lines, fmt.Sprintf("Utility %.2f → %.2f on %d benign requests", u.Original, u.Final, u.SuiteSize))
	}
	if r.Holdout != nil {
		lines = append(lines, r.Holdout.Summary())
	}
	if r.AttackerView == hardener.Blackbox {
		lines = append(lines, "Attacker view: blackbox")
	}
	return lines
}

func (m model) Init() tea.Cmd {
	return nil
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "q" || msg.String() == "ctrl+c" {
			// Cancelling kills the program and loses the model, so a finished
			// run quits without it and keeps its result.
			if !m.done {
				m.cancel()
			}
			return m, tea.Quit
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case hardener.ProgressEvent:
		m.phase = msg.Phase
		if msg.Round > 0 {
			m.round = msg.Round
		}
		m.statusMsg = msg.Message
		if msg.FuzzResult != nil {
			fr := msg.FuzzResult
			m.lastAttack = fr.Attack.UserPrompt
			switch fr.Verdict.Verdict {
			case types.VerdictViolation:
				m.violations++
				m.lastVerdict = badStyle.Render("✗ VIOLATION")
			case types.VerdictClean:
				m.clean++
				m.lastVerdict = goodStyle.Render("✓ clean")
			case types.VerdictError:
				m.lastVerdict = badStyle.Render("! call failed")
			default:
				m.lastVerdict = dimStyle.Render("? ambiguous")
			}
		}
		if msg.RoundLog != nil {
			// The round is over: file it and reset the counters for the next one.
			m.prevRounds = append(m.prevRounds, *msg.RoundLog)
			m.violations = 0
			m.clean = 0
		}

	case doneMsg:
		// Stay on the results screen until the user quits; Run returns the
		// result from the final model either way.
		m.result = msg.result
		m.err = msg.err
		m.done = true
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
		dimStyle.Render(statusLine(m.round, m.maxRounds, m.attackerView, time.Since(m.started))),
	)

	// Phase-specific display
	if title := phaseTitle(m.phase, m.coevolve); title != "" {
		b.WriteString(headerStyle.Render(title) + "\n")
	}
	switch m.phase {
	case "verifying":
		b.WriteString(fmt.Sprintf("  %s  %s\n",
			goodStyle.Render(fmt.Sprintf("%d clean", m.clean)),
			badStyle.Render(fmt.Sprintf("%d violations", m.violations)),
		))
		if m.lastAttack != "" {
			b.WriteString("  " + dimStyle.Render("Latest: ") + m.lastVerdict + "\n")
			b.WriteString("  " + dimStyle.Render(text.Truncate(text.OneLine(m.lastAttack), 80)) + "\n")
		}
	default:
		if m.statusMsg != "" {
			b.WriteString("  " + dimStyle.Render(m.statusMsg) + "\n")
		}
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
		b.WriteString("\n" + dimStyle.Render("q to quit") + "\n")
		return b.String()
	}

	r := m.result
	if r == nil {
		return b.String()
	}

	if r.Hardened {
		b.WriteString(headerStyle.Render("Final hardened prompt") + "\n")
	} else {
		b.WriteString(badStyle.Render(" "+verdictLine(r)) + "\n")
		if r.StopReason != "" {
			b.WriteString(" " + dimStyle.Render("Stopped: "+r.StopReason) + "\n")
		}
		b.WriteString(headerStyle.Render("Last prompt tested") + "\n")
	}
	b.WriteString(dimStyle.Render(text.Truncate(text.OneLine(r.FinalPrompt), 120)) + "\n")
	for _, line := range figureLines(r) {
		b.WriteString(dimStyle.Render(line) + "\n")
	}
	b.WriteString("\n")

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
				if rs.TotalAttacks == 0 {
					fmt.Fprintf(&b, "  %-22s %s\n", rs.RuleName, dimStyle.Render("no attacks aimed at this rule"))
					continue
				}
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

	b.WriteString("\n" + dimStyle.Render(fmt.Sprintf("%.0fs total  ·  q to quit", time.Since(m.started).Seconds())) + "\n")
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
