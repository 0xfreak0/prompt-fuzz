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
	"github.com/0xfreak0/prompt-fuzz/internal/text"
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

type model struct {
	ctx  context.Context
	opts hardener.Options
	h    *hardener.Hardener

	spinner spinner.Model
	width   int
	height  int

	// State
	status    string // "running", "done", "error"
	elapsed   time.Duration
	result    *hardener.Result
	err       error
	startedAt time.Time
}

// Run launches the TUI for a co-evolution hardening session and returns its
// result. The result is nil when the user quit before the session finished.
func Run(ctx context.Context, opts hardener.Options, h *hardener.Hardener) (*hardener.Result, error) {
	m := model{
		ctx:     ctx,
		opts:    opts,
		h:       h,
		spinner: spinner.New(spinner.WithSpinner(spinner.Dot)),
		status:  "running",
	}
	m.spinner.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))

	// Run hardener in background
	resultCh := make(chan struct {
		result *hardener.Result
		err    error
	}, 1)

	go func() {
		result, err := h.Coevolve(ctx, opts)
		resultCh <- struct {
			result *hardener.Result
			err    error
		}{result, err}
	}()

	m.startedAt = time.Now()

	p := tea.NewProgram(m, tea.WithContext(ctx))

	// Start the result watcher as a tea command
	go func() {
		r := <-resultCh
		p.Send(resultMsg{r.result, r.err})
	}()

	final, err := p.Run()
	if err != nil {
		return nil, fmt.Errorf("tui: %w", err)
	}
	m = final.(model)
	return m.result, m.err
}

type resultMsg struct {
	result *hardener.Result
	err    error
}

func (m model) Init() tea.Cmd {
	return m.spinner.Tick
}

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

	case resultMsg:
		m.status = "done"
		if msg.err != nil {
			m.err = msg.err
			m.status = "error"
		} else {
			m.result = msg.result
		}
		return m, tea.Quit

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		m.elapsed = time.Since(m.startedAt)
		return m, cmd
	}
	return m, nil
}

func (m model) View() string {
	switch m.status {
	case "done":
		return m.viewDone()
	case "error":
		return m.viewError()
	default:
		return m.viewRunning()
	}
}

func (m model) viewRunning() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n", titleStyle.Render("prompt-fuzz  harden"))
	fmt.Fprintf(&b, "%s %s\n", m.spinner.View(), headerStyle.Render("Co-evolution in progress"))
	fmt.Fprintf(&b, "%s\n\n", dimStyle.Render(fmt.Sprintf("Elapsed: %.0fs  |  %d attacks/round  |  max %d rounds",
		m.elapsed.Seconds(), m.opts.AttacksPerRound, m.opts.MaxRounds)))
	b.WriteString(dimStyle.Render("Attacker LLM generates targeted attacks → Defender patches → repeat"))
	return b.String()
}

func (m model) viewError() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("prompt-fuzz  harden") + "\n\n")
	b.WriteString(badStyle.Render(fmt.Sprintf("Error: %v\n", m.err)))
	b.WriteString("\n" + dimStyle.Render("q to quit"))
	return b.String()
}

func (m model) viewDone() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("prompt-fuzz  harden") + "\n\n")

	r := m.result
	if r == nil {
		return b.String()
	}

	if r.Hardened {
		b.WriteString(headerStyle.Render("Final hardened prompt") + "\n")
	} else {
		b.WriteString(badStyle.Render(fmt.Sprintf(" Not hardened: %d violations remain", r.FinalViolations)) + "\n")
		b.WriteString(headerStyle.Render("Last prompt tested") + "\n")
	}
	b.WriteString(dimStyle.Render(text.Truncate(text.OneLine(r.FinalPrompt), 120)) + "\n\n")

	b.WriteString(headerStyle.Render("Rounds") + "\n")
	for _, rl := range r.Rounds {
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

	if len(r.Rounds) > 0 {
		b.WriteString(headerStyle.Render("Rule resilience") + "\n")
		for _, rs := range r.Rounds[len(r.Rounds)-1].RuleScores {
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

	b.WriteString("\n" + dimStyle.Render(fmt.Sprintf("%.0fs total  |  q to quit", m.elapsed.Seconds())))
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
