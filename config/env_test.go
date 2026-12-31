package config

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestModelPrecedenceIsEnvironmentThenFileThenDefault(t *testing.T) {
	const (
		fileBoth     = "defaults: {target: file/t, judge: file/j}\nendpoints: {file: {base_url: 'http://file.example/v1'}}\n"
		fileNoJudge  = "defaults: {target: file/t}\nendpoints: {file: {base_url: 'http://file.example/v1'}}\n"
		fileNoTarget = "defaults: {judge: file/j}\nendpoints: {file: {base_url: 'http://file.example/v1'}}\n"
		noFile       = ""
	)
	tests := []struct {
		name       string
		file       string
		env        map[string]string
		wantTarget string
		wantJudge  string
	}{
		{"file only", fileBoth, nil, "file/t", "file/j"},
		{"environment target beats the file", fileBoth, map[string]string{EnvTarget: "env/t"}, "env/t", "file/j"},
		{"environment judge beats the file", fileBoth, map[string]string{EnvJudge: "env/j"}, "file/t", "env/j"},
		{"environment beats the file for both", fileBoth, map[string]string{EnvTarget: "env/t", EnvJudge: "env/j"}, "env/t", "env/j"},
		// An unnamed judge stays unnamed: commands then judge with the target model.
		{"file without a judge", fileNoJudge, nil, "file/t", ""},
		{"file without a judge, environment names one", fileNoJudge, map[string]string{EnvJudge: "env/j"}, "file/t", "env/j"},
		{"file without a target, environment names one", fileNoTarget, map[string]string{EnvTarget: "env/t"}, "env/t", "file/j"},

		{"default with an OpenRouter key", noFile, map[string]string{"OPENROUTER_API_KEY": "k"}, "openrouter/openai/gpt-4o-mini", "openrouter/openai/gpt-4o-mini"},
		{"default with an OpenAI key", noFile, map[string]string{"OPENAI_API_KEY": "k"}, "openai/gpt-4o-mini", "openai/gpt-4o-mini"},
		{"default with both keys", noFile, map[string]string{"OPENAI_API_KEY": "k", "OPENROUTER_API_KEY": "k"}, "openrouter/openai/gpt-4o-mini", "openrouter/openai/gpt-4o-mini"},
		{"environment target beats the default", noFile, map[string]string{"OPENROUTER_API_KEY": "k", EnvTarget: "openrouter/env-t"}, "openrouter/env-t", "openrouter/openai/gpt-4o-mini"},
		{"environment judge beats the default", noFile, map[string]string{"OPENROUTER_API_KEY": "k", EnvJudge: "openrouter/env-j"}, "openrouter/openai/gpt-4o-mini", "openrouter/env-j"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolate(t)
			for name, value := range tt.env {
				t.Setenv(name, value)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			if tt.file != noFile {
				path = writeConfig(t, tt.file)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Defaults.Target != tt.wantTarget || cfg.Defaults.Judge != tt.wantJudge {
				t.Errorf("target %q, judge %q; want %q and %q", cfg.Defaults.Target, cfg.Defaults.Judge, tt.wantTarget, tt.wantJudge)
			}
			if notice := cfg.Notice(); notice != "" {
				t.Errorf("nothing was chosen for the user, but Notice = %q", notice)
			}
		})
	}
}

func TestLoadNeedsATargetFromTheFileOrTheEnvironment(t *testing.T) {
	isolate(t)
	_, err := Load(writeConfig(t, "defaults: {judge: file/j}\nendpoints: {file: {base_url: 'http://file.example/v1'}}\n"))
	if err == nil || !strings.Contains(err.Error(), "defaults.target") || !strings.Contains(err.Error(), EnvTarget) {
		t.Errorf("err = %v, want one naming defaults.target and %s", err, EnvTarget)
	}
}

// ollama is a fake Ollama that lists the given models. It counts every request
// it receives and fails the test on any that is not the probe.
func ollama(t *testing.T, models ...string) (srv *httptest.Server, requests *atomic.Int32) {
	t.Helper()
	requests = new(atomic.Int32)
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/models" {
			t.Errorf("the probe sent %s %s, want GET /v1/models", r.Method, r.URL.Path)
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			t.Errorf("the probe sent an Authorization header: %q", auth)
		}
		ids := make([]string, len(models))
		for i, m := range models {
			ids[i] = fmt.Sprintf(`{"id": %q, "object": "model"}`, m)
		}
		fmt.Fprintf(w, `{"object": "list", "data": [%s]}`, strings.Join(ids, ","))
	}))
	t.Cleanup(srv.Close)
	return srv, requests
}

func TestOllamaIsUsedWhenThereIsNoFileAndNoKey(t *testing.T) {
	isolate(t)
	srv, requests := ollama(t, "mistral:7b", "llama3:latest", "gemma2:2b", "")
	t.Setenv(envOllamaHost, srv.URL)

	cfg, err := Load(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Defaults.Target != "ollama/gemma2:2b" || cfg.Defaults.Judge != "ollama/gemma2:2b" {
		t.Errorf("target %q, judge %q; want the alphabetically first model, ollama/gemma2:2b, for both", cfg.Defaults.Target, cfg.Defaults.Judge)
	}
	ep, model, err := cfg.Resolve(cfg.Defaults.Target)
	if err != nil {
		t.Fatal(err)
	}
	if ep.BaseURL != srv.URL+"/v1" || ep.APIKey != "" || model != "gemma2:2b" {
		t.Errorf("the target resolves to %+v, model %q; want %s/v1 with no key", ep, model, srv.URL)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("the probe made %d requests, want 1", got)
	}
	for _, want := range []string{srv.URL, "ollama/gemma2:2b", EnvTarget, EnvJudge} {
		if !strings.Contains(cfg.Notice(), want) {
			t.Errorf("Notice does not mention %q: %s", want, cfg.Notice())
		}
	}
}

func TestEnvironmentModelsBeatOllamasFirstModel(t *testing.T) {
	tests := []struct {
		env        map[string]string
		wantTarget string
		wantJudge  string
	}{
		{map[string]string{EnvTarget: "ollama/mistral:7b"}, "ollama/mistral:7b", "ollama/gemma2:2b"},
		{map[string]string{EnvJudge: "ollama/llama3:latest"}, "ollama/gemma2:2b", "ollama/llama3:latest"},
		{map[string]string{EnvTarget: "ollama/mistral:7b", EnvJudge: "ollama/llama3:latest"}, "ollama/mistral:7b", "ollama/llama3:latest"},
	}
	for _, tt := range tests {
		isolate(t)
		srv, _ := ollama(t, "mistral:7b", "llama3:latest", "gemma2:2b")
		t.Setenv(envOllamaHost, srv.URL)
		for name, value := range tt.env {
			t.Setenv(name, value)
		}
		cfg, err := Load(filepath.Join(t.TempDir(), "config.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Defaults.Target != tt.wantTarget || cfg.Defaults.Judge != tt.wantJudge {
			t.Errorf("%v: target %q, judge %q; want %q and %q", tt.env, cfg.Defaults.Target, cfg.Defaults.Judge, tt.wantTarget, tt.wantJudge)
		}
		// The notice has to name the models in use, not the ones Ollama listed first.
		if notice := cfg.Notice(); !strings.Contains(notice, "target "+tt.wantTarget) || !strings.Contains(notice, "judge "+tt.wantJudge) {
			t.Errorf("%v: Notice = %s", tt.env, notice)
		}
	}
}

func TestOllamaHostWithAndWithoutScheme(t *testing.T) {
	isolate(t)
	srv, requests := ollama(t, "llama3:latest")
	hostport := strings.TrimPrefix(srv.URL, "http://")
	for _, host := range []string{srv.URL, hostport, srv.URL + "/", "  " + hostport + " "} {
		before := requests.Load()
		t.Setenv(envOllamaHost, host)
		cfg, err := Load(filepath.Join(t.TempDir(), "config.yaml"))
		if err != nil {
			t.Errorf("OLLAMA_HOST=%q: %v", host, err)
			continue
		}
		if got := cfg.Endpoints["ollama"].BaseURL; got != srv.URL+"/v1" {
			t.Errorf("OLLAMA_HOST=%q: base URL %q, want %q", host, got, srv.URL+"/v1")
		}
		if got := requests.Load() - before; got != 1 {
			t.Errorf("OLLAMA_HOST=%q: the server received %d requests, want 1", host, got)
		}
	}
}

func TestOllamaIsNeverProbedWithAFileOrAKey(t *testing.T) {
	const file = "defaults: {target: file/t}\nendpoints: {file: {base_url: 'http://file.example/v1'}}\n"
	tests := []struct {
		name string
		file string
		env  map[string]string
	}{
		{"a config file exists", file, nil},
		{"OPENAI_API_KEY is set", "", map[string]string{"OPENAI_API_KEY": "k"}},
		{"OPENROUTER_API_KEY is set", "", map[string]string{"OPENROUTER_API_KEY": "k"}},
		{"a config file exists and a key is set", file, map[string]string{"OPENAI_API_KEY": "k"}},
	}
	for _, tt := range tests {
		isolate(t)
		srv, requests := ollama(t, "llama3:latest")
		t.Setenv(envOllamaHost, srv.URL)
		for name, value := range tt.env {
			t.Setenv(name, value)
		}
		path := filepath.Join(t.TempDir(), "config.yaml")
		if tt.file != "" {
			path = writeConfig(t, tt.file)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got := requests.Load(); got != 0 {
			t.Errorf("%s: the Ollama server received %d requests, want none", tt.name, got)
		}
		if _, ok := cfg.Endpoints["ollama"]; ok || cfg.Notice() != "" {
			t.Errorf("%s: an ollama endpoint was configured (notice %q)", tt.name, cfg.Notice())
		}
	}
}

func TestNoFileNoKeyAndNoOllamaIsAnError(t *testing.T) {
	// A server that accepts the connection and never answers, to exercise the timeout.
	release := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(silent.Close)
	t.Cleanup(func() { close(release) })

	serve := func(status int, body string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}

	tests := []struct {
		name string
		host string
		want string
	}{
		{"nothing is listening", closedAddr(t), "no local Ollama answered at http://127.0.0.1:"},
		{"the server never answers", silent.URL, "no local Ollama answered at " + silent.URL},
		{"it has no models", serve(http.StatusOK, `{"object": "list", "data": []}`), "has no models"},
		{"it is not an OpenAI-compatible server", serve(http.StatusNotFound, "404 page not found"), `answered GET /v1/models with "404 Not Found"`},
		{"it answers with something else", serve(http.StatusOK, "<html>hello</html>"), "did not answer GET /v1/models with a model list"},
		{"OLLAMA_HOST is not an address", "ftp://example", `OLLAMA_HOST="ftp://example" has an unsupported scheme`},
	}
	for _, tt := range tests {
		isolate(t)
		t.Setenv(envOllamaHost, tt.host)
		missing := filepath.Join(t.TempDir(), "config.yaml")

		start := time.Now()
		cfg, err := Load(missing)
		elapsed := time.Since(start)

		if err == nil {
			t.Errorf("%s: Load succeeded with %+v", tt.name, cfg)
			continue
		}
		for _, want := range []string{"no config file at " + missing, "neither OPENAI_API_KEY nor OPENROUTER_API_KEY is set", tt.want} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: error does not contain %q: %v", tt.name, want, err)
			}
		}
		// The probe waits 500 ms at most; the rest is slack for a loaded machine.
		if elapsed > 1500*time.Millisecond {
			t.Errorf("%s: Load took %v, want about a second at most", tt.name, elapsed)
		}
	}
}

func TestOllamaBaseURL(t *testing.T) {
	tests := []struct {
		host string
		want string // "" means an error
	}{
		{"", "http://localhost:11434"},
		{"localhost", "http://localhost:11434"},
		{"localhost:11434", "http://localhost:11434"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080"},
		{":8080", "http://localhost:8080"},
		{" 0.0.0.0 ", "http://0.0.0.0:11434"},
		{"http://localhost:11434", "http://localhost:11434"},
		{"http://localhost:11434/", "http://localhost:11434"},
		// As Ollama reads it: an explicit scheme brings its own default port.
		{"http://box.example", "http://box.example:80"},
		{"https://box.example", "https://box.example:443"},
		{"https://box.example:8443/ollama/", "https://box.example:8443/ollama"},
		{"::1", "http://[::1]:11434"},
		{"[::1]", "http://[::1]:11434"},
		{"[::1]:9000", "http://[::1]:9000"},

		{"ftp://box.example", ""},
		{"box.example:http", ""},
		{"box.example:99999", ""},
		{"a:b:c", ""},
	}
	for _, tt := range tests {
		got, err := ollamaBaseURL(tt.host)
		if (err != nil) != (tt.want == "") || got != tt.want {
			t.Errorf("ollamaBaseURL(%q) = %q, %v; want %q", tt.host, got, err, tt.want)
		}
	}
}
