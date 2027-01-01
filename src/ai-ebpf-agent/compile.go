package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Compiler wraps clang invocations for the BPF object and the userspace
// replay harness. Every invocation is bounded by a timeout.
type Compiler struct {
	Clang        string
	CCFlags      []string
	Logf         func(string, ...any)
	BuildTimeout time.Duration
}

func NewCompiler(c *Config, logf func(string, ...any)) *Compiler {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Compiler{
		Clang:        c.Clang,
		CCFlags:      c.CCFlags,
		Logf:         logf,
		BuildTimeout: 120 * time.Second,
	}
}

// CheckAvailable verifies that clang exists before we call the LLM.
func (c *Compiler) CheckAvailable() error {
	path, err := exec.LookPath(c.Clang)
	if err != nil {
		return fmt.Errorf("clang binary %q not found in PATH: %w", c.Clang, err)
	}
	c.Logf("using clang: %s", path)
	return nil
}

type compileResult struct {
	Output string
	Err    error
}

// BuildBPF compiles filter.bpf.c into filter.bpf.o inside dir.
// On failure the clang diagnostics are returned in output for LLM feedback.
func (c *Compiler) BuildBPF(ctx context.Context, dir string) (output string, err error) {
	args := []string{
		"-O2",
		"-g",
		"-target", "bpfel",
		"-ffreestanding",
		"-fno-builtin",
		"-Wall",
		"-Wno-unknown-pragmas",
		"-Wno-unused-function",
		"-I", ".",
		"-c", "filter.bpf.c",
		"-o", "filter.bpf.o",
	}
	args = append(args, c.CCFlags...)
	res := c.runInDir(ctx, dir, args...)
	if res.Err != nil {
		if isMissingExecutable(res.Err) {
			return res.Output, fmt.Errorf("clang (%s) could not be executed: %w", c.Clang, res.Err)
		}
		return res.Output, fmt.Errorf("clang -target bpf failed: %w", res.Err)
	}
	return res.Output, nil
}

// BuildHarness compiles harness.c for the host architecture.
func (c *Compiler) BuildHarness(ctx context.Context, dir, scenario string) (output string, err error) {
	args := []string{
		"-O2",
		"-Wall",
		"-Wno-unknown-pragmas",
		"-Wno-unused-function",
		"-I", ".",
	}
	if scenario == "sni" {
		args = append(args, "-DAI_SCENARIO_SNI=1")
	}
	args = append(args, "harness.c", "-o", "harness")
	res := c.runInDir(ctx, dir, args...)
	if res.Err != nil {
		if isMissingExecutable(res.Err) {
			return res.Output, fmt.Errorf("clang (%s) could not be executed: %w", c.Clang, res.Err)
		}
		return res.Output, fmt.Errorf("host clang failed to build replay harness: %w", res.Err)
	}
	return res.Output, nil
}

func (c *Compiler) runInDir(ctx context.Context, dir string, args ...string) compileResult {
	ctx, cancel := context.WithTimeout(ctx, c.BuildTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, c.Clang, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 8000 {
		text = text[:8000] + "\n... (truncated)"
	}
	if ctx.Err() == context.DeadlineExceeded {
		return compileResult{Output: text, Err: fmt.Errorf("clang timed out after %s", c.BuildTimeout)}
	}
	return compileResult{Output: text, Err: err}
}

func isMissingExecutable(err error) bool {
	var execErr *exec.Error
	return errors.As(err, &execErr)
}
