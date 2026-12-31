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

// Sampling holds the sampling parameters for one kind of model call.
type Sampling struct {
	Temperature *float64 // nil = not sent, so the provider's default applies
}

// Generation holds the optional sampling parameters sent with model calls.
// A nil field is left out of the request: some models reject the parameter,
// and zero is a meaningful value for both.
type Generation struct {
	Seed   *int64   // sent with every call
	Target Sampling // calls to the model under test
	Judge  Sampling // judge, evaluator and verifier calls
}

// UnmarshalYAML decodes the generation block strictly: a misspelt key would
// otherwise leave a run unseeded with nothing to show for it.
func (g *Generation) UnmarshalYAML(node *yaml.Node) error {
	return eachKey(node, "generation", func(key string, value *yaml.Node) (bool, error) {
		switch key {
		case "seed":
			// yaml.v3 would truncate 1.5 to 1 and run with a seed nobody asked for.
			if tag := value.ShortTag(); tag != "!!int" && tag != "!!null" {
				return true, fmt.Errorf("generation.seed: %q is not an integer (line %d)", value.Value, value.Line)
			}
			return true, decodeValue(value, "generation.seed", &g.Seed)
		case "target":
			return true, g.Target.decode(value, "generation.target")
		case "judge":
			return true, g.Judge.decode(value, "generation.judge")
		}
		return false, nil
	})
}

func (s *Sampling) decode(node *yaml.Node, path string) error {
	return eachKey(node, path, func(key string, value *yaml.Node) (bool, error) {
		if key != "temperature" {
			return false, nil
		}
		path := path + ".temperature"
		if err := decodeValue(value, path, &s.Temperature); err != nil {
			return true, err
		}
		// Written so that NaN, which compares false with everything, is rejected too.
		if t := s.Temperature; t != nil && !(*t >= 0 && *t <= 2) {
			return true, fmt.Errorf("%s: %v is outside the range 0 to 2", path, *t)
		}
		return true, nil
	})
}

// eachKey calls set for every key of the mapping at node. set reports whether
// it knows the key; an unknown one is an error naming it.
func eachKey(node *yaml.Node, path string, set func(key string, value *yaml.Node) (bool, error)) error {
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node.ShortTag() == "!!null" {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: expected a mapping (line %d)", path, node.Line)
	}
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		known, err := set(key.Value, node.Content[i+1])
		if err != nil {
			return err
		}
		if !known {
			return fmt.Errorf("unknown key %s.%s (line %d)", path, key.Value, key.Line)
		}
	}
	return nil
}

func decodeValue(node *yaml.Node, path string, out any) error {
	if err := node.Decode(out); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Config is the top-level configuration.
type Config struct {
	Defaults   ModelRoles                `yaml:"defaults"`
	Endpoints  map[string]EndpointConfig `yaml:"endpoints"`
	Generation Generation                `yaml:"generation"`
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
