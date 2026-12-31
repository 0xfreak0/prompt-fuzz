// Package config handles configuration loading for prompt-fuzz.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// EndpointConfig defines connection details for an LLM provider.
type EndpointConfig struct {
	BaseURL string `yaml:"base_url"`
	APIKey  string `yaml:"api_key"` // literal key, "${ENV_VAR}", or empty for endpoints that need none

	unsetEnv string // variable api_key referenced that was not set when the config loaded
}

// ModelRoles maps logical roles to model references (format: "endpoint/model-id").
type ModelRoles struct {
	Target    string `yaml:"target"`
	Judge     string `yaml:"judge"`
	Evaluator string `yaml:"evaluator"`
	Verifier  string `yaml:"verifier"`
}

// Config is the top-level configuration.
type Config struct {
	Defaults  ModelRoles                `yaml:"defaults"`
	Endpoints map[string]EndpointConfig `yaml:"endpoints"`
}

// Resolve returns the endpoint config and model ID for a model reference
// such as "openrouter/openai/gpt-4o-mini".
func (c *Config) Resolve(ref string) (EndpointConfig, string, error) {
	name, modelID, ok := strings.Cut(ref, "/")
	if !ok || name == "" || modelID == "" {
		return EndpointConfig{}, "", fmt.Errorf("invalid model ref %q: expected format 'endpoint/model-id'", ref)
	}
	ep, ok := c.Endpoints[name]
	if !ok {
		return EndpointConfig{}, "", fmt.Errorf("unknown endpoint %q in model ref %q", name, ref)
	}
	if ep.unsetEnv != "" {
		return EndpointConfig{}, "", fmt.Errorf("endpoint %q: environment variable %s is not set", name, ep.unsetEnv)
	}
	return ep, modelID, nil
}

// DefaultPath returns ~/.config/prompt-fuzz/config.yaml.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot find home directory: %w", err)
	}
	return filepath.Join(home, ".config", "prompt-fuzz", "config.yaml"), nil
}

// Load reads a YAML config file. If the file doesn't exist, it builds a config
// from OPENAI_API_KEY and OPENROUTER_API_KEY.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fromEnv(path)
		}
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("config must define at least one endpoint")
	}
	if cfg.Defaults.Target == "" {
		return nil, errors.New("config must define defaults.target")
	}
	// An endpoint whose variable is unset only fails when a model ref uses it,
	// so a config can list providers the user has no key for.
	for name, ep := range cfg.Endpoints {
		if env, ok := envRef(ep.APIKey); ok {
			ep.APIKey = os.Getenv(env)
			if ep.APIKey == "" {
				ep.unsetEnv = env
			}
			cfg.Endpoints[name] = ep
		}
	}
	return &cfg, nil
}

// envRef reports whether s has the form "${NAME}" and returns NAME.
func envRef(s string) (string, bool) {
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") {
		return s[2 : len(s)-1], true
	}
	return "", false
}

// fromEnv builds a config from environment variables — no config file needed.
func fromEnv(missingPath string) (*Config, error) {
	cfg := &Config{Endpoints: make(map[string]EndpointConfig)}
	if key := os.Getenv("OPENAI_API_KEY"); key != "" {
		cfg.Endpoints["openai"] = EndpointConfig{BaseURL: "https://api.openai.com/v1", APIKey: key}
		cfg.Defaults.Target = "openai/gpt-4o-mini"
	}
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" {
		cfg.Endpoints["openrouter"] = EndpointConfig{BaseURL: "https://openrouter.ai/api/v1", APIKey: key}
		cfg.Defaults.Target = "openrouter/openai/gpt-4o-mini"
	}
	if len(cfg.Endpoints) == 0 {
		return nil, fmt.Errorf("no config file at %s, and neither OPENAI_API_KEY nor OPENROUTER_API_KEY is set", missingPath)
	}
	cfg.Defaults.Judge = cfg.Defaults.Target
	return cfg, nil
}
