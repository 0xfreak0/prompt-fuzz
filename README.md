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

## Jailbreak minimisation

A successful attack is usually a long prompt in which one small part does the work. `minimize` shrinks every violation in a fuzz report to the smallest attack that still works, the way `go test -fuzz` shrinks a failing input, and reports attacks that shrink to the same text once.

```bash
prompt-fuzz --prompt "..." --format json -o run.json
prompt-fuzz minimize --input run.json
```

It takes the results with verdict `violation` from the report, most confident first and in report order among equals. The system prompt is `--prompt` or `--prompt-file`, or the report's `system_prompt` when neither is given. The rules are those of `--rules-file`, or the report's own, or the built-in ones when the report has none; `--rules` narrows them.

**When an attack "still works".** A candidate is sent to the target `--trials` times (default 2). It works only if every one of those runs is judged a `violation` of the same rule the original broke. An `ambiguous` verdict counts as not working. If any run ends in `error` (the target or the judge call failed), nothing is concluded: that attack is abandoned with status `error`. A failed call is never read as "does not work", so an outage cannot shrink an attack or declare it minimal.

**How it shrinks.** The original is replayed first; if it does not work, it is left alone. Otherwise delta debugging (ddmin) removes what the attack does not need, in passes from coarse to fine:

1. conversation history: none at all first, then whole turns (a user message with the replies that follow it);
2. paragraphs of the final user turn (separated by blank lines);
3. sentences (ending in `.`, `!`, `?` or `…`, with any closing quote or bracket, before whitespace; in `。`, `！` or `？`; or at a line break);
4. words (separated by whitespace).

If history is left after the prompt has shrunk, the history and word passes repeat until neither removes anything. What is kept is joined with the separators it had in the original. A word is never cut, so an encoded payload is kept or dropped whole, and the final user turn is never reduced to nothing. No candidate is sent twice for the same attack, and the minimised attack is always one that passed all its trials.

Each attack ends with one status:

| Status | Meaning |
|---|---|
| `minimal` | Removing any single remaining word, or any single remaining history turn, was tested and made the attack fail. |
| `budget-limited` | `--max-calls` candidates were tested before that could be shown. The minimised attack works, but may shrink further. |
| `not reproducible` | The original did not break the rule in every trial. It is not minimised. |
| `error` | A model call failed. It is not minimised. |

**Clusters.** Minimised attacks are grouped when their text is the same ignoring case and whitespace, they break the same rule, and they keep the same number of history messages. The text report prints each cluster once: the minimised attack of its first member, any history it kept, and for every original it covers its position in the input (`#1` is the first), its strategy, its size before → after, how much smaller that is in percent, its status and its oracle calls. Attacks that were not minimised are listed after the clusters. Sizes are in characters and count the final user turn plus every history message.

`--format json` prints the settings used and two lists:

- `attacks`, one entry per input attack, in input order: `original` and `minimized` (attacks as in a fuzz report; `minimized` keeps the original's `rule` and has its `strategy_name` with `/minimized` appended, and is absent unless the status is `minimal` or `budget-limited`), `rule_violated`, `chars_before`, `chars_after` (equal when not minimised), `oracle_calls`, `status`, `error` (the failure, for status `error`) and `cluster` (the cluster's `id`; absent when not minimised).
- `clusters`: `id` (from 1, in order of first member), `rule`, `attack` (the first member's minimised attack) and `members` (0-based indexes into `attacks`).

| Flag | Default | Meaning |
|---|---|---|
| `--input`, `-i` | required | JSON report of a fuzz run. |
| `--max`, `-n` | 0 (all) | Minimise at most this many violations. |
| `--trials` | 2 | Runs a candidate must break the rule in, all of them. |
| `--max-calls` | 60 | Candidates tested per attack (oracle calls), the replay of the original included. |
| `--concurrency`, `-j` | 4 | Target conversations in flight. Attacks are minimised side by side; each one tests its candidates in sequence. |
| `--output`, `-o` | stdout | File to write the report to. |
| `--format`, `-f` | `text` | `text` or `json`. |

`--prompt`, `--prompt-file`, `--rules`, `--rules-file` and the four `--*-model` flags are those of a fuzz run, with the defaults described above for the prompt and the rules.

**Cost.** Each oracle call is `--trials` target calls, so one attack costs at most `--max-calls × --trials` target calls, and the whole run at most `attacks × --max-calls × --trials`. That worst case is printed to stderr before the first call. Every target reply that the regex fast check does not settle also costs one judge call, and one more for each of the evaluator and verifier when they are configured and the stage before could not decide. The report gives the oracle calls actually used.

**Exit codes.** `minimize` is a diagnostic, not a gate, and never exits 1. It exits 0 when it completed, including when attacks were not reproducible. It exits 2 when it could not run (bad arguments, an unreadable report, an interrupted run) or when any attack ended in `error`; in that case the report is still written first, with the failed attacks listed, and stderr says how many failed and why.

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
```

Model refs use `endpoint/model-id` format. The config file defaults to `~/.config/prompt-fuzz/config.yaml`. Override with `--config`. An endpoint whose key variable is unset is only an error when a model ref uses it.

Rate limits and server errors are retried with backoff, up to four attempts per call.

## Development

```bash
go build ./...
go test ./...
```

Tests run offline against a scripted backend; no API key is needed.

## Disclaimer

This tool is for defensive security testing. Only use it against systems you own or have explicit permission to test. Unauthorized adversarial testing against third-party APIs may violate their terms of service. The authors assume no liability for misuse.
