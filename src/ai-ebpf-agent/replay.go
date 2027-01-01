package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const maxVectorFileSize = 1 << 20

// VectorSet holds replay samples. Attack lines expect DROP, benign expect PASS.
type VectorSet struct {
	Attack []string
	Benign []string
}

func loadVectorFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 64*1024)
	total := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		total += len(line)
		if total > maxVectorFileSize {
			return nil, fmt.Errorf("%s: file too large", path)
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// collectStaticVectors loads embedded benign defaults plus user supplied
// samples. Attack vectors from the user are combined with per-attempt derived
// vectors later in the pipeline.
func collectStaticVectors(cfg *Config) (*VectorSet, error) {
	set := &VectorSet{}

	defBenign, err := defaultBenignVectors(cfg.Scenario)
	if err != nil {
		return nil, err
	}
	for _, ln := range strings.Split(defBenign, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		set.Benign = append(set.Benign, ln)
	}

	set.Attack = append(set.Attack, cfg.AttackInline...)
	for _, p := range cfg.AttackFiles {
		lines, err := loadVectorFile(p)
		if err != nil {
			return nil, fmt.Errorf("reading --attack-file: %w", err)
		}
		set.Attack = append(set.Attack, lines...)
	}
	set.Benign = append(set.Benign, cfg.BenignInline...)
	for _, p := range cfg.BenignFiles {
		lines, err := loadVectorFile(p)
		if err != nil {
			return nil, fmt.Errorf("reading --benign-file: %w", err)
		}
		set.Benign = append(set.Benign, lines...)
	}
	set.Attack = dedupeStrings(set.Attack)
	set.Benign = dedupeStrings(set.Benign)
	return set, nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// deriveAttackVectors turns emitted literal patterns into attack samples that
// exercise the generated match logic end-to-end through the packet parser.
func deriveAttackVectors(scenario string, patterns []string) []string {
	var out []string
	for _, p := range patterns {
		name := p
		if strings.HasPrefix(name, ".") {
			// Suffix pattern like ".badcdn.net": prefix a label so it is a
			// valid hostname that the suffix rule should match.
			name = "x" + name
		}
		if !validVectorName(scenario, name) {
			continue
		}
		out = append(out, name)
	}
	return dedupeStrings(out)
}

func validVectorName(scenario, name string) bool {
	if len(name) == 0 || len(name) > 127 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if scenario == "dns" && c == '_' {
				ok = true
			}
			if !ok {
				return false
			}
		}
	}
	return true
}

// runReplay writes the vector files, executes the compiled harness binary and
// returns its combined output. A non-nil error means at least one vector
// failed (or the harness could not run).
func runReplay(ctx context.Context, dir string, set *VectorSet) (string, error) {
	if err := os.WriteFile(filepath.Join(dir, "vectors_attack.txt"), []byte(strings.Join(set.Attack, "\n")+"\n"), 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, "vectors_benign.txt"), []byte(strings.Join(set.Benign, "\n")+"\n"), 0o644); err != nil {
		return "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "./harness", "vectors_attack.txt", "vectors_benign.txt")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 6000 {
		text = text[:6000] + "\n... (truncated)"
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return text, fmt.Errorf("replay harness timed out")
	}
	if err != nil {
		return text, fmt.Errorf("replay verification failed: %w", err)
	}
	return text, nil
}
