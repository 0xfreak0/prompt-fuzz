// Package config handles configuration loading for prompt-fuzz.
package config

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Environment variables that hold a model ref ("endpoint/model-id"). Each
// overrides its entry in the config file and the built-in default; a command's
// own flag overrides the variable.
const (
	EnvTarget = "PROMPT_FUZZ_TARGET" // overrides defaults.target
	EnvJudge  = "PROMPT_FUZZ_JUDGE"  // overrides defaults.judge
)

const (
	// envOllamaHost is Ollama's own variable for where its server is.
	envOllamaHost     = "OLLAMA_HOST"
	defaultOllamaPort = "11434"
	// ollamaProbeTimeout is short because the probe delays a first run that
	// has no Ollama, and a local server that is up answers well within it.
	ollamaProbeTimeout = 500 * time.Millisecond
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

	ollama string // base URL of the local Ollama that Load fell back to, or ""
}

// Notice returns a message for the user when Load had to choose the endpoint
// and models itself, and "" otherwise. The caller prints it: this package
// never writes to the terminal.
func (c *Config) Notice() string {
	if c.ollama == "" {
		return ""
	}
	return fmt.Sprintf("No config file and no API key in the environment, so the local Ollama at %s is used: "+
		"target %s, judge %s. Without %s or %s (set them to ollama/<model>) the model is the first that Ollama lists, in sorted order.",
		c.ollama, c.Defaults.Target, c.Defaults.Judge, EnvTarget, EnvJudge)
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

// Load reads the YAML config file at path.
//
// If there is no file at path, the config is built from OPENAI_API_KEY and
// OPENROUTER_API_KEY, with gpt-4o-mini as target and judge. If neither key is
// set either, Load looks for a local Ollama at OLLAMA_HOST (default
// http://localhost:11434), waiting at most half a second for it, and uses its
// first model; Notice then says so. No request is made when a file exists or
// a key is set.
//
// Whichever of these supplied the defaults, PROMPT_FUZZ_TARGET and
// PROMPT_FUZZ_JUDGE replace the target and the judge.
func Load(path string) (*Config, error) {
	cfg, err := fromFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cfg, err = withoutFile(path)
	}
	if err != nil {
		return nil, err
	}
	// The one place the environment is laid over the file and the built-in
	// defaults, so every command that reads Defaults sees the same models.
	cfg.Defaults.Target = cmp.Or(os.Getenv(EnvTarget), cfg.Defaults.Target)
	cfg.Defaults.Judge = cmp.Or(os.Getenv(EnvJudge), cfg.Defaults.Judge)
	if cfg.Defaults.Target == "" {
		return nil, fmt.Errorf("config must define defaults.target, or %s must be set", EnvTarget)
	}
	return cfg, nil
}

// fromFile reads the config file. The error wraps os.ErrNotExist when there is none.
func fromFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("config must define at least one endpoint")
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

// withoutFile builds a config from the environment: the API keys if one is
// set, otherwise a local Ollama if one answers.
func withoutFile(missingPath string) (*Config, error) {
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
		// Only here, with no file and no key, is the network touched.
		base, model, err := localOllama(os.Getenv(envOllamaHost))
		if err != nil {
			return nil, fmt.Errorf("no config file at %s, neither OPENAI_API_KEY nor OPENROUTER_API_KEY is set, and %w", missingPath, err)
		}
		cfg.Endpoints["ollama"] = EndpointConfig{BaseURL: base + "/v1"}
		cfg.Defaults.Target = "ollama/" + model
		cfg.ollama = base
	}
	cfg.Defaults.Judge = cfg.Defaults.Target
	return cfg, nil
}

// localOllama asks the Ollama that host (an OLLAMA_HOST value) points at which
// models it has, through its OpenAI-compatible API, and returns its base URL
// and the first model in sorted order. The error completes the sentence
// "there is no key, and ...".
func localOllama(host string) (base, model string, err error) {
	if base, err = ollamaBaseURL(host); err != nil {
		return "", "", err
	}
	client := &http.Client{Timeout: ollamaProbeTimeout}
	resp, err := client.Get(base + "/v1/models")
	if err != nil {
		// The *url.Error repeats the URL; its cause is the part worth showing.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return "", "", fmt.Errorf("no local Ollama answered at %s (%w)", base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("the server at %s answered GET /v1/models with %q, so it is not a usable Ollama", base, resp.Status)
	}
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return "", "", fmt.Errorf("the server at %s did not answer GET /v1/models with a model list (%w)", base, err)
	}
	for _, m := range list.Data {
		if m.ID != "" && (model == "" || m.ID < model) {
			model = m.ID
		}
	}
	if model == "" {
		return "", "", fmt.Errorf("the local Ollama at %s has no models (pull one with \"ollama pull\")", base)
	}
	return base, model, nil
}

// ollamaBaseURL turns an OLLAMA_HOST value into a base URL the way Ollama
// reads it: the scheme defaults to http and the host to localhost; the port
// defaults to 11434, or to the scheme's own port when a scheme is given.
func ollamaBaseURL(host string) (string, error) {
	value := strings.TrimSpace(host)
	port := defaultOllamaPort
	scheme, rest, hasScheme := strings.Cut(value, "://")
	switch {
	case !hasScheme:
		scheme, rest = "http", value
	case scheme == "http":
		port = "80"
	case scheme == "https":
		port = "443"
	default:
		return "", fmt.Errorf("%s=%q has an unsupported scheme (use http or https)", envOllamaHost, host)
	}

	hostport, path, _ := strings.Cut(rest, "/")
	name := strings.Trim(hostport, "[]") // a bare host, or an IPv6 address with no port
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		name, port = h, p
	}
	if name == "" {
		name = "localhost"
	}
	if strings.Contains(name, ":") {
		if _, err := netip.ParseAddr(name); err != nil {
			return "", fmt.Errorf("%s=%q is not a host, host:port or URL", envOllamaHost, host)
		}
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return "", fmt.Errorf("%s=%q has an invalid port %q", envOllamaHost, host, port)
	}

	base := scheme + "://" + net.JoinHostPort(name, port)
	if path = strings.Trim(path, "/"); path != "" {
		base += "/" + path
	}
	return base, nil
}
