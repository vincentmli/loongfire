package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TokenUsage mirrors DeepSeek API usage accounting.
type TokenUsage struct {
	PromptTokens          int `json:"prompt_tokens"`
	CompletionTokens      int `json:"completion_tokens"`
	TotalTokens           int `json:"total_tokens"`
	PromptCacheHitTokens  int `json:"prompt_cache_hit_tokens,omitempty"`
	PromptCacheMissTokens int `json:"prompt_cache_miss_tokens,omitempty"`
}

func (u *TokenUsage) Add(o Usage) {
	u.PromptTokens += o.PromptTokens
	u.CompletionTokens += o.CompletionTokens
	u.TotalTokens += o.TotalTokens
	u.PromptCacheHitTokens += o.PromptCacheHitTokens
	u.PromptCacheMissTokens += o.PromptCacheMissTokens
}

// AttemptRecord documents a failed generation attempt.
type AttemptRecord struct {
	Attempt          int    `json:"attempt"`
	Stage            string `json:"stage"`
	Error            string `json:"error"`
	PromptTokens     int    `json:"prompt_tokens,omitempty"`
	CompletionTokens int    `json:"completion_tokens,omitempty"`
}

// ReplaySummary records the replay gate result.
type ReplaySummary struct {
	AttackVectors []string `json:"attack_vectors"`
	BenignVectors []string `json:"benign_vectors"`
	OutputFile    string   `json:"output_file"`
}

// Manifest is written to <output-dir>/manifest.json for auditability.
type Manifest struct {
	Tool        string            `json:"tool"`
	Version     string            `json:"version"`
	GeneratedAt string            `json:"generated_at"`
	Status      string            `json:"status"`
	Scenario    string            `json:"scenario"`
	Loader      string            `json:"loader"`
	Model       string            `json:"model"`
	APIBase     string            `json:"api_base"`
	Attempts    int               `json:"attempts"`
	MaxAttempts int               `json:"max_attempts"`
	Function    string            `json:"function,omitempty"`
	Patterns    []string          `json:"patterns"`
	Tokens      TokenUsage        `json:"tokens"`
	Artifacts   map[string]string `json:"artifacts,omitempty"`
	Object      *ObjectInfo       `json:"object,omitempty"`
	Replay      *ReplaySummary    `json:"replay,omitempty"`
	Plan        *LoadPlan         `json:"load_plan,omitempty"`
	Notes       string            `json:"notes"`
	Errors      []AttemptRecord   `json:"errors,omitempty"`
}

// Result is returned to the CLI on both success and failure.
type Result struct {
	Manifest     *Manifest
	OutputDir    string
	ObjectPath   string
	ManifestPath string
}

// Agent orchestrates generation, compilation and replay verification.
type Agent struct {
	cfg     *Config
	spec    *scenarioSpec
	client  *DeepSeekClient
	comp    *Compiler
	vectors *VectorSet
	logf    func(string, ...any)
}

func NewAgent(c *Config, logf func(string, ...any)) (*Agent, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	spec, err := lookupScenario(c.Scenario)
	if err != nil {
		return nil, err
	}
	comp := NewCompiler(c, logf)
	if err := comp.CheckAvailable(); err != nil {
		return nil, err
	}
	vecs, err := collectStaticVectors(c)
	if err != nil {
		return nil, err
	}
	return &Agent{
		cfg:     c,
		spec:    spec,
		client:  NewDeepSeekClient(c, logf),
		comp:    comp,
		vectors: vecs,
		logf:    logf,
	}, nil
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}

func writeJSON(path string, v any) error {
	// Keep "<iface>" style placeholders readable instead of \u003c...\u003e.
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(buf.String()), 0o644)
}

// Run executes the generate -> validate -> compile -> replay loop.
func (a *Agent) Run(ctx context.Context) (*Result, error) {
	dir := a.cfg.OutputDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("creating output directory %s: %w", dir, err)
	}

	// Static sources are rendered once per run.
	compatH, err := embeddedCompatHeader()
	if err != nil {
		return nil, err
	}
	parseH, err := embeddedParseHeader()
	if err != nil {
		return nil, err
	}
	bpfSrc, err := renderBPF(a.cfg.Loader, a.spec.Name)
	if err != nil {
		return nil, err
	}
	harnessSrc, err := renderHarness()
	if err != nil {
		return nil, err
	}
	for name, content := range map[string]string{
		"ai_compat.h":  compatH,
		"ai_parse.h":   parseH,
		"filter.bpf.c": bpfSrc,
		"harness.c":    harnessSrc,
	} {
		if err := writeFile(filepath.Join(dir, name), content); err != nil {
			return nil, err
		}
	}
	// Remove artifacts from any previous run so a stale .o can never look new.
	for _, stale := range []string{"filter.bpf.o", "harness", "ai_core.h", "generated.c", "manifest.json", "replay.log"} {
		_ = os.Remove(filepath.Join(dir, stale))
	}

	manifestPath := filepath.Join(dir, "manifest.json")
	objPath := filepath.Join(dir, "filter.bpf.o")

	plan, err := loaderPlan(a.cfg.Loader)
	if err != nil {
		return nil, err
	}

	manifest := &Manifest{
		Tool:        "ai-ebpf-agent",
		Version:     version,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Status:      "failed",
		Scenario:    a.spec.Name,
		Loader:      a.cfg.Loader,
		Model:       a.cfg.Model,
		APIBase:     a.cfg.APIBase,
		MaxAttempts: a.cfg.MaxAttempts,
		Patterns:    []string{},
		Plan:        plan,
		Notes:       loaderNotes(a.cfg.Loader),
	}
	failResult := func() *Result {
		return &Result{Manifest: manifest, OutputDir: dir, ManifestPath: manifestPath}
	}

	a.logf("scenario=%s loader=%s model=%s api_base=%s key_source=%s",
		a.spec.Name, a.cfg.Loader, a.cfg.Model, a.cfg.APIBase, a.cfg.APIKeySource)

	msgs := []Message{
		{Role: "system", Content: systemPrompt(a.spec)},
		{Role: "user", Content: userPrompt(a.spec, a.cfg.CVE, a.cfg.Hint)},
	}

	var totalUsage TokenUsage
	var lastErr error
	var lastRaw string

	recordFailure := func(attempt int, stage, detail string, u Usage) {
		manifest.Errors = append(manifest.Errors, AttemptRecord{
			Attempt:          attempt,
			Stage:            stage,
			Error:            truncate(detail, 1000),
			PromptTokens:     u.PromptTokens,
			CompletionTokens: u.CompletionTokens,
		})
	}

	attemptsMade := 0
	for attempt := 1; attempt <= a.cfg.MaxAttempts; attempt++ {
		attemptsMade = attempt
		a.logf("attempt %d/%d: calling %s ...", attempt, a.cfg.MaxAttempts, a.cfg.Model)

		reply, err := a.client.Chat(ctx, msgs)
		if err != nil {
			lastErr = fmt.Errorf("DeepSeek API call failed: %w", err)
			recordFailure(attempt, "api", lastErr.Error(), Usage{})
			break
		}
		totalUsage.Add(reply.Usage)
		manifest.Tokens = totalUsage
		a.logf("attempt %d/%d: response received (%d prompt + %d completion tokens, finish=%s)",
			attempt, a.cfg.MaxAttempts, reply.Usage.PromptTokens, reply.Usage.CompletionTokens, reply.FinishReason)

		raw := reply.Content
		lastRaw = raw
		_ = writeFile(filepath.Join(dir, fmt.Sprintf("attempt-%d.md", attempt)), raw)

		fail := func(stage, detail string) {
			lastErr = fmt.Errorf("%s: %s", stage, truncate(detail, 2000))
			recordFailure(attempt, stage, detail, reply.Usage)
			a.logf("attempt %d/%d: %s failed", attempt, a.cfg.MaxAttempts, stage)
			msgs = append(msgs,
				Message{Role: "assistant", Content: nonEmpty(raw)},
				Message{Role: "user", Content: retryFeedback(stage, detail)},
			)
		}

		if strings.TrimSpace(raw) == "" {
			fail("generation", fmt.Sprintf("model returned empty content (finish_reason=%s)", reply.FinishReason))
			continue
		}
		if reply.FinishReason == "length" {
			fail("generation", "model response was truncated (finish_reason=length); produce a shorter function")
			continue
		}

		fn, err := extractFunction(raw)
		if err != nil {
			fail("validation", err.Error())
			continue
		}
		gen, err := prepareGenerated(fn)
		if err != nil {
			fail("validation", err.Error())
			continue
		}
		a.logf("attempt %d/%d: function validated (%d literal patterns)", attempt, a.cfg.MaxAttempts, len(gen.Patterns))

		coreH, err := renderCore(gen)
		if err != nil {
			return failResult(), err
		}
		if err := writeFile(filepath.Join(dir, "ai_core.h"), coreH); err != nil {
			return failResult(), err
		}
		if err := writeFile(filepath.Join(dir, "generated.c"), gen.Raw+"\n"); err != nil {
			return failResult(), err
		}

		bpfOut, err := a.comp.BuildBPF(ctx, dir)
		if err != nil {
			detail := strings.TrimSpace(bpfOut)
			if detail == "" {
				detail = err.Error()
			}
			fail("BPF compile (clang -target bpfel)", detail)
			continue
		}
		a.logf("attempt %d/%d: BPF compile ok -> filter.bpf.o", attempt, a.cfg.MaxAttempts)

		// Preflight the ELF object without libbpf/root: it must have the
		// program section the chosen loader selects and a GPL license.
		// A failure here is an internal/template bug, not something the LLM
		// can fix, so it aborts instead of consuming another attempt.
		objInfo, err := inspectBPFObject(objPath, plan.Section)
		if err != nil {
			_ = os.Remove(objPath)
			manifest.Status = "failed"
			manifest.Attempts = attempt
			manifest.Tokens = totalUsage
			_ = writeJSON(manifestPath, manifest)
			return failResult(), fmt.Errorf("BPF object preflight failed: %w", err)
		}
		a.logf("attempt %d/%d: ELF preflight ok (section=%s, %d bytes, license=%s, btf=%v)",
			attempt, a.cfg.MaxAttempts, objInfo.ProgramSection, objInfo.ProgramBytes, objInfo.License, objInfo.HasBTF)

		harnessOut, err := a.comp.BuildHarness(ctx, dir, a.spec.Name)
		if err != nil {
			detail := strings.TrimSpace(harnessOut)
			if detail == "" {
				detail = err.Error()
			}
			fail("replay harness compile (host clang)", detail)
			continue
		}
		_ = harnessOut

		attacks := dedupeStrings(append(append([]string{}, a.vectors.Attack...),
			deriveAttackVectors(a.spec.Name, gen.Patterns)...))
		vectorSet := &VectorSet{Attack: attacks, Benign: a.vectors.Benign}
		replayOut, err := runReplay(ctx, dir, vectorSet)
		_ = writeFile(filepath.Join(dir, "replay.log"), replayOut+"\n")
		if err != nil {
			detail := strings.TrimSpace(replayOut)
			if detail == "" {
				detail = err.Error()
			}
			// Remove the replay binary on failure too; sources and log remain.
			_ = os.Remove(filepath.Join(dir, "harness"))
			fail("replay verification (attack vectors must DROP, benign vectors must PASS)", detail)
			continue
		}
		_ = os.Remove(filepath.Join(dir, "harness"))

		manifest.Status = "ok"
		manifest.Attempts = attempt
		manifest.Function = gen.Raw
		manifest.Patterns = gen.Patterns
		if manifest.Patterns == nil {
			manifest.Patterns = []string{}
		}
		manifest.Tokens = totalUsage
		manifest.Object = objInfo
		manifest.Replay = &ReplaySummary{
			AttackVectors: attacks,
			BenignVectors: a.vectors.Benign,
			OutputFile:    "replay.log",
		}
		manifest.Artifacts = map[string]string{
			"bpf_object":       "filter.bpf.o",
			"bpf_source":       "filter.bpf.c",
			"generated_source": "generated.c",
			"core_header":      "ai_core.h",
			"parse_header":     "ai_parse.h",
			"compat_header":    "ai_compat.h",
			"harness_source":   "harness.c",
			"replay_log":       "replay.log",
			"attack_vectors":   "vectors_attack.txt",
			"benign_vectors":   "vectors_benign.txt",
		}
		if err := writeJSON(manifestPath, manifest); err != nil {
			return failResult(), err
		}
		return &Result{
			Manifest:     manifest,
			OutputDir:    dir,
			ObjectPath:   objPath,
			ManifestPath: manifestPath,
		}, nil
	}

	manifest.Status = "failed"
	manifest.Attempts = attemptsMade
	manifest.Tokens = totalUsage
	if lastRaw != "" {
		manifest.Function = truncate(lastRaw, 4000)
	}
	if err := writeJSON(manifestPath, manifest); err != nil {
		return failResult(), err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("generation failed without a specific error")
	}
	return failResult(), fmt.Errorf("generation failed after %d attempt(s): %w", attemptsMade, lastErr)
}

func nonEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(empty response)"
	}
	return s
}
