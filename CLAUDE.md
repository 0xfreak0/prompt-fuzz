# prompt-fuzz contributor guide (for humans and AI agents)

## Setup

```bash
go build ./...
```

No external services needed at build time. Tests use real API calls — set `OPENROUTER_API_KEY` or `OPENAI_API_KEY` before running.

## Project structure

```
prompt-fuzz/
  main.go              # CLI (cobra), all subcommands
  types/types.go       # Domain types: Rule, Attack, Verdict, FuzzResult
  config/config.go     # YAML config loading, env var fallback
  backend/backend.go   # OpenAI-compatible HTTP client
  strategy/            # Attack strategies
    strategy.go        # Interface + registry
    roleplay.go, authority.go, encoding.go, context_stuff.go, multiturn.go
  verifier/verifier.go # JEV pipeline: fast regex checks → LLM judge → eval → verifier
  fuzzer/fuzzer.go     # Concurrent attack orchestrator
  mutator/mutator.go   # LLM-powered variant generation from violations
  hardener/hardener.go # Fuzz → patch → re-fuzz loop
  reporter/reporter.go # Text + JSON output
```

## Conventions

- All LLM calls go through `backend.Backend` — never call APIs directly.
- New strategies: implement `strategy.Strategy`, register in `strategy.NewRegistry()`.
- Verdict is a type, not a string. Use `types.VerdictClean`, `types.VerdictViolation`, `types.VerdictAmbiguous`.
- Fast checks are regex-only. Ambiguous cases escalate to the LLM judge.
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
