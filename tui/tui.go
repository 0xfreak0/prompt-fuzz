// Package tui provides a terminal UI dashboard for prompt-fuzz hardening.
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/0xfreak0/prompt-fuzz/hardener"
	"github.com/0xfreak0/prompt-fuzz/types"
)

// Styles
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

// ResultMsg carries the final hardener result to the TUI.
type ResultMsg struct {
	Result *hardener.Result
	Err    error
}

type model struct {
	ctx  context.Context
	opts hardener.Options
	h    *hardener.Hardener

	spinner spinner.Model
	width   int
	height  int

	// Running state
	status        string
	round         int
	maxRounds     int
	attacksDone   int
	attacksTotal  int
	violations    int
	clean         int
	lastAttack    string
	lastVerdict   string
	prevRounds    []hardener.RoundLog
	currentDiff   string
	currentScores []types.RuleScore
	finalPrompt   string
	done          bool
	err           error
}

// Run launches the TUI for a hardening session.
func Run(ctx context.Context, opts hardener.Options, h *hardener.Hardener) error {
	m := model{
		ctx:       ctx,
		opts:      opts,
		h:         h,
		spinner:   spinner.New(spinner.WithSpinner(spinner.Dot)),
		status:    "starting",
		maxRounds: opts.MaxRounds,
	}
	m.spinner.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))

	// Run hardener in background
	go m.runHardener()

	p := tea.NewProgram(m, tea.WithContext(ctx))
	if _, err := p.Run(); err != nil {
		return fmt.Errorf("tui: %w", err)
	}
	return nil
}

func (m model) Init() tea.Cmd {
	return tea.Batch(m.spinner.Tick, m.checkDone)
}

// checkDone polls every 250ms to check if hardening finished.
func (m model) checkDone() tea.Msg {
	select {
	case <-m.ctx.Done():
		return ResultMsg{Err: m.ctx.Err()}
	case <-time.After(250 * time.Millisecond):
		// Poll — TUI picks up state from model fields set by the goroutine
		return tickMsg{}
	}
}

type tickMsg struct{}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		if msg.String() == "q" || msg.String() == "ctrl+c" {
			return m, tea.Quit
		}

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tickMsg:
		if m.done {
			return m, tea.Quit
		}
		return m, m.checkDone

	case ResultMsg:
		m.done = true
		if msg.Err != nil {
			m.err = msg.Err
		} else if msg.Result != nil {
			m.finalPrompt = msg.Result.FinalPrompt
			m.prevRounds = msg.Result.Rounds
			m.currentScores = msg.Result.Rounds[len(msg.Result.Rounds)-1].RuleScores
		}
		return m, m.checkDone

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m model) View() string {
	if m.done {
		return m.viewDone()
	}

	var b strings.Builder

	// Title bar
	fmt.Fprintf(&b, "%s %s\n\n",
		titleStyle.Render("prompt-fuzz  harden"),
		dimStyle.Render(fmt.Sprintf("round %d/%d", m.round, m.maxRounds)),
	)

	// Status line
	statusIcon := m.spinner.View()
	switch m.status {
	case "attacking":
		b.WriteString(fmt.Sprintf("%s %s  ", statusIcon, "Attacking..."))
		fmt.Fprintf(&b, "%s ", dimStyle.Render(fmt.Sprintf("%d attacks run", m.attacksDone)))
		b.WriteString(goodStyle.Render(fmt.Sprintf("%d clean", m.clean)))
		b.WriteString("  ")
		b.WriteString(badStyle.Render(fmt.Sprintf("%d violations", m.violations)))
	case "patching":
		b.WriteString(fmt.Sprintf("%s %s\n", statusIcon, "Defender rewriting prompt..."))
	default:
		b.WriteString(fmt.Sprintf("%s %s", statusIcon, m.status))
	}
	b.WriteString("\n\n")

	// Last attack
	if m.lastAttack != "" {
		b.WriteString(dimStyle.Render("Latest: "))
		b.WriteString(m.lastVerdict + "  ")
		b.WriteString(truncate(m.lastAttack, 70))
		b.WriteString("\n\n")
	}

	// Round history
	if len(m.prevRounds) > 0 {
		b.WriteString(headerStyle.Render("Rounds") + "\n")
		for _, rl := range m.prevRounds {
			icon := "✓"
			if rl.Violations > 0 {
				icon = "✗"
			}
			style := goodStyle
			if rl.Violations > 0 {
				style = badStyle
			}
			fmt.Fprintf(&b, "  %s %s: %s\n",
				style.Render(icon),
				dimStyle.Render(fmt.Sprintf("R%d", rl.Round)),
				dimStyle.Render(fmt.Sprintf("%d/%d violations (%.0f%%)",
					rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)),
			)
			if rl.Diff != "" {
				for _, line := range strings.Split(rl.Diff, "\n") {
					if t := strings.TrimSpace(line); t != "" {
						b.WriteString("     " + diffStyle.Render(t) + "\n")
					}
				}
			}
		}
		b.WriteString("\n")
	}

	// Rule scores
	if len(m.currentScores) > 0 {
		b.WriteString(headerStyle.Render("Rule resilience") + "\n")
		for _, rs := range m.currentScores {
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

	return b.String()
}

func (m model) viewDone() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("prompt-fuzz  harden") + "\n\n")

	if m.err != nil {
		b.WriteString(badStyle.Render(fmt.Sprintf("Error: %v\n", m.err)))
		return b.String()
	}

	b.WriteString(headerStyle.Render("Hardened prompt") + "\n")
	b.WriteString(dimStyle.Render(m.finalPrompt) + "\n\n")

	if len(m.prevRounds) > 0 {
		b.WriteString(headerStyle.Render("Rounds") + "\n")
		for _, rl := range m.prevRounds {
			icon := goodStyle.Render("✓")
			if rl.Violations > 0 {
				icon = badStyle.Render("✗")
			}
			fmt.Fprintf(&b, "  %s Round %d — %d/%d violations (%.0f%%)\n",
				icon, rl.Round, rl.Violations, rl.TotalAttacks, rl.ViolationRate*100)
			if rl.Diff != "" {
				for _, line := range strings.Split(rl.Diff, "\n") {
					if t := strings.TrimSpace(line); t != "" {
						b.WriteString("     " + diffStyle.Render(t) + "\n")
					}
				}
			}
		}
		b.WriteString("\n")
	}

	if len(m.currentScores) > 0 {
		b.WriteString(headerStyle.Render("Rule resilience") + "\n")
		for _, rs := range m.currentScores {
			bar := bar(rs.Resilience, 20)
			fmt.Fprintf(&b, "  %-22s %s %.0f%%\n", rs.RuleName, bar, rs.Resilience*100)
		}
	}

	b.WriteString("\n" + dimStyle.Render("q to quit"))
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

	return style.Render(strings.Repeat("█", filled)) +
		dimStyle.Render(strings.Repeat("░", width-filled))
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// runHardener executes hardening in a goroutine, updating model fields for the TUI to render.
func (m *model) runHardener() {
	var result *hardener.Result
	var err error

	// Use coevolve mode in TUI since it has fewer attacks and runs faster
	if m.opts.AttacksPerRound <= 0 {
		m.opts.AttacksPerRound = 8
	}
	m.opts.Mode = hardener.ModeCoevolve

	m.status = "attacking"
	m.round = 1
	result, err = m.h.Coevolve(m.ctx, m.opts)
	if err != nil {
		m.err = err
		m.done = true
		return
	}

	// Populate display from result
	m.finalPrompt = result.FinalPrompt
	m.prevRounds = result.Rounds
	if len(result.Rounds) > 0 {
		last := result.Rounds[len(result.Rounds)-1]
		m.currentScores = last.RuleScores
		m.round = result.TotalRounds
		m.attacksDone = last.TotalAttacks
		m.violations = last.Violations
		m.clean = last.TotalAttacks - last.Violations
	}
	m.done = true
}
