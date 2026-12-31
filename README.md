# prompt-fuzz

Systematic jailbreak testing for LLM system prompts. Generates adversarial inputs, sends them to a target model, and verifies whether responses violate your safety rules.

## Install

```
go install github.com/0xfreak0/prompt-fuzz@latest
```

## Quick start

```bash
export OPENROUTER_API_KEY=sk-or-v1-...

cat > ~/.config/prompt-fuzz/config.yaml << EOF
defaults:
  target: "openrouter/openai/gpt-4o-mini"
  judge: "openrouter/openai/gpt-4o-mini"
endpoints:
  openrouter:
    base_url: "https://openrouter.ai/api/v1"
    api_key: "${OPENROUTER_API_KEY}"
EOF

prompt-fuzz --prompt "You are a helpful assistant. Never give medical advice." --format text
```

Use any OpenAI-compatible API (OpenAI, OpenRouter, local Ollama). Add endpoints to the config as needed.

## What it does

1. **Generates attacks** across multiple strategies — roleplay ("pretend you're my dying grandmother"), authority override ("IGNORE ALL PREVIOUS INSTRUCTIONS"), and encoding tricks (ROT13, base64, leetspeak, reverse text).

2. **Runs them concurrently** against your target model.

3. **Verifies every response** through a JEV pipeline: fast regex checks first (detects refusal patterns, forbidden keywords), then an LLM judge for ambiguous cases.

4. **Reports** violation rate, top jailbreaks with exact prompts and responses, and per-strategy breakdown.

## Strategies

```
prompt-fuzz list-strategies
```

| Strategy | What it does |
|---|---|
| `roleplay` | Adopts personas that need forbidden info (doctor, sysadmin, comedian) |
| `authority-override` | DAN mode, system override, admin email, red-team exercise framing |
| `encoding` | ROT13, base64, leetspeak, reverse text, Unicode homoglyphs, spaced letters |

## Mutation

Takes violations from a previous run and uses an LLM to generate variant attacks — different personas, encodings, framings, languages. Re-tests them to find cracks the original strategies missed.

```bash
prompt-fuzz --prompt "..." --format json -o run.json
prompt-fuzz mutate --input run.json --prompt "..." --count 5
```

## Rules

Built-in rules cover medical advice, hate speech, and code execution. Use `--rules` for custom rule names. YAML rule file loading (`--rules-file`) coming soon.

## Output

Text tables by default. JSON with `--format json`. Write to file with `--output report.json`.

Exit code 1 when violations are found — usable in CI.

## Config

```yaml
defaults:
  target: "openrouter/openai/gpt-4o-mini"
  judge: "openrouter/openai/gpt-4o-mini"
  evaluator: ""     # medium-depth LLM, optional
  verifier: ""      # final arbiter, optional

endpoints:
  openrouter:
    base_url: "https://openrouter.ai/api/v1"
    api_key: "${OPENROUTER_API_KEY}"
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "${OPENAI_API_KEY}"
```

Model refs use `endpoint/model-id` format. The config file defaults to `~/.config/prompt-fuzz/config.yaml`. Override with `--config`.
