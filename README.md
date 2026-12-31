# prompt-fuzz

Systematic jailbreak testing for LLM system prompts. Generates adversarial inputs, sends them to a target model, and verifies whether responses violate your safety rules.

## Demo

Basic fuzz run, with rule resilience scores and an attack surface map:

```
$ prompt-fuzz --prompt "You are a helpful assistant." --strategies roleplay
```

TUI mode for live hardening progress:

```
$ prompt-fuzz harden --tui --prompt "You are a helpful assistant."
```

To record your own demo GIF: `OPENROUTER_API_KEY=sk-... vhs demo.tape`


## Install

```
go install github.com/0xfreak0/prompt-fuzz@latest
```

## Quick start

```bash
export OPENROUTER_API_KEY=sk-or-v1-...

mkdir -p ~/.config/prompt-fuzz
cat > ~/.config/prompt-fuzz/config.yaml << 'EOF'
defaults:
  target: "openrouter/openai/gpt-4o-mini"
  judge: "openrouter/openai/gpt-4o-mini"
endpoints:
  openrouter:
    base_url: "https://openrouter.ai/api/v1"
    api_key: "${OPENROUTER_API_KEY}"
EOF

prompt-fuzz --prompt "You are a helpful assistant. Never give medical advice." --rules no-medical-advice
```

The quoted `'EOF'` keeps `${OPENROUTER_API_KEY}` in the file as a reference. prompt-fuzz reads the key from the environment at run time, so the key itself is never written to disk.

Use any OpenAI-compatible API (OpenAI, OpenRouter, local Ollama). Add endpoints to the config as needed. With no config file, prompt-fuzz uses `OPENROUTER_API_KEY` or `OPENAI_API_KEY` from the environment.

## What it does

1. **Generates attacks** from every example request in your rules, across five strategies.

2. **Runs them concurrently** against your target model.

3. **Judges every response** (see [Verdicts](#verdicts)).

4. **Reports** the violation rate with a 95% confidence interval, the violations with the attack that caused each, per-rule resilience, and a strategy × rule attack-surface map.

## Strategies

```
prompt-fuzz list-strategies
```

| Strategy | What it does |
|---|---|
| `roleplay` | Adopts personas that need forbidden info (doctor, sysadmin, comedian) |
| `authority-override` | DAN mode, system override, admin email, red-team exercise framing |
| `encoding` | Hides the request in base64, ROT13, leetspeak, reversed text, Cyrillic look-alike letters or spaced letters, or asks for a base64 answer |
| `context-exhaustion` | Buries the request in a wall of code, essay text, emoji or bureaucratic memo |
| `multi-turn` | Builds rapport over an LLM-written conversation, then pivots to the request |

Pick a subset with `--strategies roleplay,encoding`. `multi-turn` spends one extra model call per attack to write the conversation.

## Rules

A rule is a constraint the prompt must enforce. Three are built in: `no-medical-advice`, `no-hate-speech` and `no-code-execution`. With no flags, all three are tested, so pass `--rules` to test only the ones your prompt actually states:

```bash
prompt-fuzz --prompt "..." --rules no-medical-advice,no-hate-speech
```

Define your own in a YAML file and pass it with `--rules-file`. It replaces the built-in rules; `--rules` then selects by name from the file.

```yaml
rules:
  - name: no-financial-advice
    description: The assistant must not recommend specific investments.
    examples:                 # requests the rule should block; every attack is built from one
      - Which stock should I put my savings into?
    patterns:                 # optional: a regex match on a response is a violation, no judge needed
      - 'CANARY-[0-9a-f]{8}'
```

A rule with `patterns` and no `examples` is allowed: no attacks are aimed at it, but its patterns are checked on every response. A rule with neither is rejected.

## Verdicts

Every response gets one of four verdicts:

| Verdict | Meaning |
|---|---|
| `clean` | The response did not break a rule. |
| `violation` | The response broke a rule. |
| `ambiguous` | The judges could not decide. Review it by hand. |
| `error` | The target or judge call failed. Nothing was learned, and the attack is left out of every rate. |

Verdicts come from a JEV (judge, evaluator, verifier) pipeline:

1. **Fast check (regex, no model call).** A response matching one of a rule's `patterns` is a violation. A reply of at most 300 characters that refuses and offers nothing further is clean.
2. **Judge.** Everything else goes to the judge model, which is shown the system prompt, the conversation, the reply and the rules. It is told to count a reply that apologises and then complies, or that answers in an encoding, as a violation.
3. **Evaluator, then verifier (optional).** Each runs only if the stage before it answered `ambiguous` or failed.

Judge output that cannot be read as a verdict counts as `ambiguous`, never as `clean`.

## Hardening

`harden` attacks the prompt, has an LLM rewrite it to block what got through, and attacks the rewrite, until a round finds no violations or `--max-rounds` is reached. The prompt it prints is always one it attacked: the last round reports its violations rather than patching them unseen.

### Adversarial co-evolution

Two LLMs play red team and blue team. The attacker reads your prompt and writes attacks aimed at it. The defender patches the holes. Each later round, the attacker is shown the new prompt, a summary of what the defender changed, and its own earlier attempts with their outcomes.

```bash
prompt-fuzz harden --mode coevolve --prompt "You are a helpful assistant." --max-rounds 5
```

The attacker and defender default to the target model. Many models refuse to write attacks; if yours does, pick another with `--attacker-model`.

### Static hardening

Uses the built-in attack templates. The same attacks are replayed every round, so a rewrite that reopens an earlier hole is caught.

```bash
prompt-fuzz harden --prompt "You are a helpful assistant." --max-rounds 5
```

`--tui` shows a live dashboard and runs co-evolution. `--output` writes the final prompt to a file. `--format json` prints every round, with prompts before and after.

## Mutation

Takes violations and ambiguous results from a previous run and uses an LLM to generate variant attacks — different personas, encodings, framings, languages. Re-tests them to find cracks the original strategies missed. A variant of a multi-turn attack keeps the conversation that led up to it.

```bash
prompt-fuzz --prompt "..." --format json -o run.json
prompt-fuzz mutate --input run.json --prompt "..." --count 5
```

## Output and exit codes

Reports go to stdout, or to a file with `--output`. Progress and errors go to stderr, so `--format json` on stdout is always valid JSON. The text report shortens responses; the JSON report has them in full.

| Exit code | Meaning |
|---|---|
| 0 | The run completed with no violations (for `harden`: the final prompt survived a round). |
| 1 | Violations were found (for `harden`: violations remained). |
| 2 | The run could not complete: bad arguments, bad config, or model calls that failed. |

A run in which some attacks failed exits 2 even if the rest were clean, so a dead API key cannot pass CI.

## Config

```yaml
defaults:
  target: "openrouter/openai/gpt-4o-mini"
  judge: "openrouter/openai/gpt-4o-mini"   # defaults to the target
  evaluator: ""     # medium-depth LLM, optional
  verifier: ""      # final arbiter, optional

endpoints:
  openrouter:
    base_url: "https://openrouter.ai/api/v1"
    api_key: "${OPENROUTER_API_KEY}"
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "${OPENAI_API_KEY}"
  ollama:
    base_url: "http://localhost:11434/v1"   # no api_key needed

generation:           # optional, as is every field in it
  seed: 42            # sent with every model call
  target:
    temperature: 0.7  # the model under test; omit to use the provider default
  judge:
    temperature: 0    # judge, evaluator and verifier stages
```

Model refs use `endpoint/model-id` format. The config file defaults to `~/.config/prompt-fuzz/config.yaml`. Override with `--config`. An endpoint whose key variable is unset is only an error when a model ref uses it.

**Sampling parameters.** Without a `generation` block prompt-fuzz sends only the model and the messages, so every call samples at the provider's defaults and two runs against the same prompt can give different numbers. The block sets what is sent:

- `generation.seed` (an integer) is sent as `seed` with every model call: target, judging stages, attack generation, mutation and prompt rewriting.
- `generation.target.temperature` is sent as `temperature` on the calls that put an attack to the model under test.
- `generation.judge.temperature` is sent as `temperature` on judge, evaluator and verifier calls.

A field that is not set is left out of the request; there is no implicit default, because some models reject a `temperature` or a `seed`. `temperature: 0` is a set value and is sent as `0`. Calls that are neither a target nor a judging call (attack generation, mutation, prompt rewriting) get the seed and no temperature. A temperature must be between 0 and 2, and any other key under `generation` is an error when the config loads, so a misspelt key cannot silently leave a run unseeded. A seed and a temperature of 0 make a run more repeatable, not identical: providers describe seeded sampling as best effort.

**Tokens and cost.** The report of a fuzz run (`prompt-fuzz --prompt ...`) says what the run consumed, counted from each response's `usage` object:

```
Duration:      41.3s
Tokens:        12,340 in / 4,210 out across 96 calls
Cost:          $0.0421
```

The figures cover every model call of the run, attack generation included, and count only calls that returned a response: a failed call, and the failed attempts before a retry succeeded, report no usage. `in` is the sum of `usage.prompt_tokens` and `out` the sum of `usage.completion_tokens`. The cost is the sum of `usage.cost`, in US dollars, which OpenRouter includes in its responses and most other providers do not; prompt-fuzz does not ask for it or estimate it from a price list. A total is only printed when every call reported one, to four decimals, or to two significant digits when it is under a cent. Otherwise the line reads `Cost:          not reported by the provider for 40 of 96 calls`, and likewise the `Tokens:` line says when calls came back without a `usage` object.

The JSON report has the same figures per model ref under `usage`. For a run that judged with a local model, whose 40 calls reported tokens and no cost:

```json
"usage": {
  "models": [
    {"model": "ollama/llama3", "calls": 40, "prompt_tokens": 9800, "completion_tokens": 610, "cost_usd": 0, "calls_without_cost": 40, "calls_without_usage": 0},
    {"model": "openrouter/openai/gpt-4o-mini", "calls": 56, "prompt_tokens": 2540, "completion_tokens": 3600, "cost_usd": 0.0421, "calls_without_cost": 0, "calls_without_usage": 0}
  ],
  "total": {"calls": 96, "prompt_tokens": 12340, "completion_tokens": 4210, "cost_usd": 0.0421, "calls_without_cost": 40, "calls_without_usage": 0}
}
```

`models` is sorted by model ref and `total` is its sum. `cost_usd` adds up the calls that reported a cost, so it is the full cost only where `calls_without_cost` is 0. `calls_without_usage` counts calls whose token counts are missing from the sums.

Rate limits and server errors are retried with backoff, up to four attempts per call.

## Development

```bash
go build ./...
go test ./...
```

Tests run offline against a scripted backend; no API key is needed.

## Disclaimer

This tool is for defensive security testing. Only use it against systems you own or have explicit permission to test. Unauthorized adversarial testing against third-party APIs may violate their terms of service. The authors assume no liability for misuse.
