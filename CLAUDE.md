# prompt-fuzz contributor guide (for humans and AI agents)

## Setup

```bash
go build ./...
go test ./...
```

No external services or API keys are needed to build or test. Tests script every model with `backend/backendtest.Fake`; CLI tests in `main_test.go` run against an `httptest` server.

## Project structure

```
prompt-fuzz/
  main.go              # run(): builds the command tree, maps errors to exit codes
  cmd_common.go        # Shared flag groups (prompt, rules, models, output) and helpers
  cmd_<name>.go        # One subcommand per file; each registers itself in init()
  types/               # Domain types: Rule, Attack, Verdict, FuzzResult, RunResult
  config/              # YAML config loading, env var fallback
  rules/               # Built-in rules, --rules selection, --rules-file loading
  backend/             # OpenAI-compatible HTTP client with retries
    backendtest/       # Scripted Backend for tests
  strategy/            # Attack strategies: interface, registry, one file per strategy
  verifier/            # JEV pipeline: regex fast check → LLM judge → evaluator → verifier
  fuzzer/              # Generates attacks and runs them concurrently
  mutator/             # LLM-powered variant generation from violations
  hardener/            # Attack → patch → re-attack loop (static and coevolve)
  reporter/            # Text + JSON output
  tui/                 # Dashboard for `harden --tui`
  internal/            # llmjson (JSON out of model replies), text, stats
```

## Conventions

- All LLM calls go through `backend.Backend` — never call APIs directly.
- New strategies: implement `strategy.Strategy`, register in `strategy.NewRegistry()`.
- New subcommands: add `cmd_<name>.go` with a `new<Name>Cmd()` constructor and `commands = append(commands, new<Name>Cmd)` in its `init()`. Reuse the flag groups in `cmd_common.go`.
- Every `types.Attack` sets `Rule` to the name of the rule it targets; per-rule scores depend on it.
- Verdict is a type, not a string. Use `types.VerdictClean`, `types.VerdictViolation`, `types.VerdictAmbiguous`, `types.VerdictError`.
- A failed model call is `VerdictError`, never clean. Unreadable judge output is `VerdictAmbiguous`, never clean.
- Fast checks make no model call, and only settle what text matching can: rule `patterns`, a verbatim echo of the system prompt for rules with `detect_prompt_echo`, and bare refusals. Everything else goes to the LLM judge.
- Parse model replies with `internal/llmjson`; shorten text with `internal/text.Truncate` (rune-safe).
- Reports go to stdout, progress and logs to stderr. Exit codes: 0 clean, 1 violations, 2 the run could not complete.
- Model refs are `endpoint/model-id` (e.g., `openrouter/openai/gpt-4o-mini`).

## Never commit

- API keys, bearer tokens, or credentials of any kind.
- Real attack outputs that contain actual jailbreak content verbatim in source files. Test data goes in `/tmp`.
- Large binary files.

## Commit hook

A pre-commit hook blocks commits containing API key patterns. Install it:

```bash
cp scripts/pre-commit .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```
