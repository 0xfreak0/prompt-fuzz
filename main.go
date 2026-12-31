// prompt-fuzz is a systematic jailbreak testing tool for system prompts.
//
// It generates adversarial user inputs using multiple attack strategies,
// sends them to a target model, and verifies whether the responses violate
// specified safety rules using a JEV (Judge-Evaluator-Verifier) pipeline.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/spf13/cobra"
)

const version = "0.1.0"

// Exit codes. CI can tell "the prompt failed" (1) from "the run failed" (2).
const (
	exitOK         = 0
	exitViolations = 1 // the run completed and found violations
	exitError      = 2 // the run could not complete, or its inputs were wrong
)

// errViolations is returned by a command whose run completed and found
// violations. The command has already printed its report.
var errViolations = errors.New("violations found")

// commands holds a constructor for every subcommand. Each cmd_*.go file
// registers its own in init, so adding a command touches no shared code.
var commands []func() *cobra.Command

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the CLI and returns its exit code. Reports go to stdout;
// progress, logs and errors go to stderr.
func run(args []string, stdout, stderr io.Writer) int {
	log.SetOutput(stderr)

	root := newRootCmd()
	for _, newCmd := range commands {
		root.AddCommand(newCmd())
	}
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.Execute()
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errViolations):
		return exitViolations
	default:
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return exitError
	}
}
