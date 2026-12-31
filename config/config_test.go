package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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

func TestLoadWithoutAFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "config.yaml")

	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("OPENROUTER_API_KEY", "")
	if _, err := Load(missing); err == nil {
		t.Error("Load succeeded with no config file and no key in the environment")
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
