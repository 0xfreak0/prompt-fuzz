package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// isolate clears every variable Load reads and points the Ollama probe at a
// port nothing listens on, so neither the developer's shell nor an Ollama
// running on their machine can change what a test sees.
func isolate(t *testing.T) {
	t.Helper()
	for _, name := range []string{"OPENAI_API_KEY", "OPENROUTER_API_KEY", EnvTarget, EnvJudge} {
		t.Setenv(name, "")
	}
	t.Setenv(envOllamaHost, closedAddr(t))
}

// closedAddr returns a local host:port that refuses connections.
func closedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

const twoEndpoints = `
defaults:
  target: "set/model-a"
  judge: "set/model-a"
endpoints:
  set:
    base_url: "https://set.example/v1"
    api_key: "${PF_TEST_SET_KEY}"
  unset:
    base_url: "https://unset.example/v1"
    api_key: "${PF_TEST_UNSET_KEY}"
  keyless:
    base_url: "http://localhost:11434/v1"
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadExpandsKeysFromTheEnvironment(t *testing.T) {
	isolate(t)
	t.Setenv("PF_TEST_SET_KEY", "value-from-env")
	t.Setenv("PF_TEST_UNSET_KEY", "")

	cfg, err := Load(writeConfig(t, twoEndpoints))
	if err != nil {
		t.Fatalf("a config listing an endpoint with no key must still load: %v", err)
	}

	ep, model, err := cfg.Resolve("set/vendor/model-a")
	if err != nil {
		t.Fatal(err)
	}
	if ep.APIKey != "value-from-env" || model != "vendor/model-a" {
		t.Errorf("Resolve = key %q, model %q", ep.APIKey, model)
	}

	if _, _, err := cfg.Resolve("unset/model"); err == nil || !strings.Contains(err.Error(), "PF_TEST_UNSET_KEY") {
		t.Errorf("using an endpoint whose variable is unset: err = %v, want one naming the variable", err)
	}
	if _, _, err := cfg.Resolve("keyless/llama3"); err != nil {
		t.Errorf("an endpoint with no api_key is valid: %v", err)
	}
}

func TestResolveRejectsBadRefs(t *testing.T) {
	isolate(t)
	t.Setenv("PF_TEST_SET_KEY", "k")
	cfg, err := Load(writeConfig(t, twoEndpoints))
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"", "model-only", "/model", "set/", "nowhere/model"} {
		if _, _, err := cfg.Resolve(ref); err == nil {
			t.Errorf("Resolve(%q) succeeded", ref)
		}
	}
}

const oneEndpoint = `
defaults:
  target: "local/model-a"
endpoints:
  local:
    base_url: "http://localhost:11434/v1"
`

func TestGenerationBlockIsOptional(t *testing.T) {
	for name, block := range map[string]string{
		"no block":        "",
		"empty block":     "generation:\n",
		"empty role":      "generation:\n  target:\n",
		"null parameters": "generation:\n  seed:\n  judge:\n    temperature:\n",
	} {
		cfg, err := Load(writeConfig(t, oneEndpoint+block))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if g := cfg.Generation; g.Seed != nil || g.Target.Temperature != nil || g.Judge.Temperature != nil {
			t.Errorf("%s: generation = %+v, want nothing set", name, g)
		}
		if cfg.Defaults.Target != "local/model-a" {
			t.Errorf("%s: target = %q", name, cfg.Defaults.Target)
		}
	}
}

func TestGenerationKeepsZeroApartFromUnset(t *testing.T) {
	cfg, err := Load(writeConfig(t, oneEndpoint+`
generation:
  seed: 0
  judge:
    temperature: 0
`))
	if err != nil {
		t.Fatal(err)
	}
	g := cfg.Generation
	if g.Seed == nil || *g.Seed != 0 {
		t.Errorf("seed: 0 loaded as %v, want a set zero", g.Seed)
	}
	if g.Judge.Temperature == nil || *g.Judge.Temperature != 0 {
		t.Errorf("judge temperature: 0 loaded as %v, want a set zero", g.Judge.Temperature)
	}
	if g.Target.Temperature != nil {
		t.Errorf("target temperature was not configured but loaded as %v", *g.Target.Temperature)
	}

	cfg, err = Load(writeConfig(t, oneEndpoint+"generation: {seed: 42, target: {temperature: 0.7}, judge: {temperature: 2}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	g = cfg.Generation
	if *g.Seed != 42 || *g.Target.Temperature != 0.7 || *g.Judge.Temperature != 2 {
		t.Errorf("generation = seed %d, target %v, judge %v", *g.Seed, *g.Target.Temperature, *g.Judge.Temperature)
	}
}

func TestGenerationRejectsBadValuesAndUnknownKeys(t *testing.T) {
	for block, wantInError := range map[string]string{
		"generation:\n  target:\n    temperature: 2.1\n":    "generation.target.temperature",
		"generation:\n  judge:\n    temperature: -0.5\n":    "generation.judge.temperature",
		"generation:\n  judge:\n    temperature: .nan\n":    "generation.judge.temperature",
		"generation:\n  judge:\n    temperature: warm\n":    "generation.judge.temperature",
		"generation:\n  seed: 1.5\n":                        "generation.seed",
		"generation:\n  temperature: 0.2\n":                 "generation.temperature",
		"generation:\n  seeed: 42\n":                        "generation.seeed",
		"generation:\n  target:\n    top_p: 0.9\n":          "generation.target.top_p",
		"generation:\n  judge:\n    seed: 42\n":             "generation.judge.seed",
		"generation:\n  evaluator:\n    temperature: 0\n":   "generation.evaluator",
		"generation: 42\n":                                  "generation",
		"generation:\n  target: 0.7\n":                      "generation.target",
		"generation:\n  seed: 42\n  judge: [0]\n":           "generation.judge",
		"generation:\n  seed: 42\n  target:\n    temp: 1\n": "generation.target.temp",
	} {
		_, err := Load(writeConfig(t, oneEndpoint+block))
		if err == nil {
			t.Errorf("config with\n%sloaded without an error", block)
			continue
		}
		if !strings.Contains(err.Error(), wantInError) {
			t.Errorf("config with\n%serr = %v, want one naming %s", block, err, wantInError)
		}
	}
}

func TestUnknownKeysOutsideGenerationStillLoad(t *testing.T) {
	if _, err := Load(writeConfig(t, oneEndpoint+"notes: kept for my own reference\n")); err != nil {
		t.Errorf("a key outside the generation block was rejected: %v", err)
	}
}

func TestLoadWithoutAFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "config.yaml")

	isolate(t)
	if _, err := Load(missing); err == nil {
		t.Error("Load succeeded with no config file, no key in the environment and no Ollama")
	}

	t.Setenv("OPENROUTER_API_KEY", "k")
	cfg, err := Load(missing)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Defaults.Target == "" || cfg.Defaults.Judge == "" {
		t.Errorf("defaults = %+v, want a target and a judge", cfg.Defaults)
	}
	if _, _, err := cfg.Resolve(cfg.Defaults.Target); err != nil {
		t.Errorf("the default target does not resolve: %v", err)
	}
}
