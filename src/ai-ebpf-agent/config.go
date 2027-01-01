package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultAPIBase = "https://api.deepseek.com"
	defaultModel   = "deepseek-chat"
	maxCVEInput    = 64 << 10
)

// Config holds runtime configuration. APIKey is never serialised or logged.
type Config struct {
	CVE          string
	CVEFile      string
	UseStdin     bool
	Scenario     string
	Loader       string
	OutputDir    string
	Model        string
	APIBase      string
	APIKeyFile   string
	MaxAttempts  int
	MaxTokens    int
	Temperature  float64
	Timeout      time.Duration
	Clang        string
	Hint         string
	CCFlags      []string
	AttackInline []string
	AttackFiles  []string
	BenignInline []string
	BenignFiles  []string

	// Runtime secrets (never serialised).
	APIKey       string            `json:"-"`
	APIKeySource string            `json:"-"`
	EnvValues    map[string]string `json:"-"`
}

// Normalize validates flags and fills in defaults that do not depend on secrets.
func (c *Config) Normalize() error {
	c.Scenario = strings.ToLower(strings.TrimSpace(c.Scenario))
	if c.Scenario == "" {
		c.Scenario = "dns"
	}
	switch c.Scenario {
	case "dns", "sni":
	default:
		return fmt.Errorf("unsupported scenario %q (supported: dns, sni)", c.Scenario)
	}

	c.Loader = strings.ToLower(strings.TrimSpace(c.Loader))
	if c.Loader == "" {
		c.Loader = "xdp"
	}
	if _, ok := loaderSpec(c.Loader); !ok {
		return fmt.Errorf("unsupported loader %q (supported: xdp, tc)", c.Loader)
	}

	n := 0
	if strings.TrimSpace(c.CVE) != "" {
		n++
	}
	if c.CVEFile != "" {
		n++
	}
	if c.UseStdin {
		n++
	}
	if n != 1 {
		return errors.New("exactly one input must be given: --cve, --cve-file or --stdin")
	}

	if c.OutputDir == "" {
		c.OutputDir = filepath.Join("out", c.Loader+"-"+c.Scenario)
	}
	if c.MaxAttempts < 1 {
		return errors.New("--max-attempts must be >= 1")
	}
	if c.MaxAttempts > 10 {
		return errors.New("--max-attempts must be <= 10")
	}
	if c.MaxTokens < 256 {
		return errors.New("--max-tokens must be >= 256")
	}
	if c.Timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	if c.Clang == "" {
		c.Clang = "clang"
	}
	return nil
}

// defaultEnvFilePaths lists key files that are OUTSIDE the source repository.
func defaultEnvFilePaths() []string {
	var paths []string
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		paths = append(paths, filepath.Join(xdg, "ai-ebpf-agent", "env"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".config", "ai-ebpf-agent", "env"))
	}
	paths = append(paths, "/etc/ai-ebpf-agent/env")
	return paths
}

func parseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	vals := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 64*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected KEY=VALUE", path, lineNo)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 {
			if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
				v = v[1 : len(v)-1]
			}
		}
		if k == "" {
			return nil, fmt.Errorf("%s:%d: empty key", path, lineNo)
		}
		vals[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return vals, nil
}

func warnIfPermissive(path string, stderr io.Writer) {
	st, err := os.Stat(path)
	if err != nil {
		return
	}
	if st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(stderr, "ai-ebpf-agent: warning: %s is readable by other users (mode %04o); run: chmod 600 %s\n",
			path, st.Mode().Perm(), path)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// resolveSecrets loads the DeepSeek API key and base/model defaults.
// The key is kept in memory only and never passed to the LLM prompt.
func resolveSecrets(c *Config, stderr io.Writer) error {
	applyEnvFile := func(vals map[string]string, source string) {
		c.EnvValues = vals
		if c.APIKey == "" {
			if k := firstNonEmpty(vals["DEEPSEEK_API_KEY"], vals["LLM_API_KEY"]); k != "" {
				c.APIKey = k
				c.APIKeySource = source
			}
		}
		if c.APIBase == "" {
			c.APIBase = firstNonEmpty(vals["DEEPSEEK_API_BASE"], vals["LLM_API_BASE"])
		}
		if c.Model == "" {
			c.Model = firstNonEmpty(vals["DEEPSEEK_MODEL"], vals["LLM_MODEL"])
		}
	}

	// Process environment has priority over env files (unless --api-key-file
	// was given explicitly, in which case that file is authoritative).
	envVals := map[string]string{}
	for _, k := range []string{
		"DEEPSEEK_API_KEY", "LLM_API_KEY",
		"DEEPSEEK_API_BASE", "LLM_API_BASE",
		"DEEPSEEK_MODEL", "LLM_MODEL",
	} {
		if v := os.Getenv(k); v != "" {
			envVals[k] = v
		}
	}

	if c.APIKeyFile != "" {
		vals, err := parseEnvFile(c.APIKeyFile)
		if err != nil {
			return fmt.Errorf("cannot read --api-key-file: %w", err)
		}
		warnIfPermissive(c.APIKeyFile, stderr)
		merged := map[string]string{}
		for k, v := range envVals {
			merged[k] = v
		}
		for k, v := range vals {
			merged[k] = v
		}
		applyEnvFile(merged, "file "+c.APIKeyFile)
	} else {
		applyEnvFile(envVals, "environment")
		for _, p := range defaultEnvFilePaths() {
			if c.APIKey != "" {
				break
			}
			st, err := os.Stat(p)
			if err != nil || st.IsDir() {
				continue
			}
			vals, err := parseEnvFile(p)
			if err != nil {
				return fmt.Errorf("cannot read %s: %w", p, err)
			}
			warnIfPermissive(p, stderr)
			applyEnvFile(vals, "file "+p)
		}
	}

	if c.APIKey == "" {
		return errors.New("no DeepSeek API key found: export DEEPSEEK_API_KEY, pass --api-key-file, " +
			"or create ~/.config/ai-ebpf-agent/env (chmod 600) with DEEPSEEK_API_KEY=sk-...")
	}
	if c.APIBase == "" {
		c.APIBase = defaultAPIBase
	}
	if c.Model == "" {
		c.Model = defaultModel
	}
	c.APIBase = strings.TrimRight(c.APIBase, "/")
	return nil
}

func loadCVE(c *Config, stdin io.Reader) (string, error) {
	var data []byte
	var err error
	switch {
	case strings.TrimSpace(c.CVE) != "":
		data = []byte(c.CVE)
	case c.CVEFile != "":
		f, e := os.Open(c.CVEFile)
		if e != nil {
			return "", fmt.Errorf("cannot read --cve-file: %w", e)
		}
		defer f.Close()
		data, err = io.ReadAll(io.LimitReader(f, maxCVEInput+1))
		if err != nil {
			return "", fmt.Errorf("reading --cve-file: %w", err)
		}
	default:
		data, err = io.ReadAll(io.LimitReader(stdin, maxCVEInput+1))
		if err != nil {
			return "", fmt.Errorf("reading stdin: %w", err)
		}
	}
	if len(data) > maxCVEInput {
		return "", fmt.Errorf("CVE description is too large (limit %d bytes)", maxCVEInput)
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "", errors.New("CVE description is empty")
	}
	// Normalise line endings for deterministic prompts.
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return text, nil
}
