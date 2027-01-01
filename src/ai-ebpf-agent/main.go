package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const version = "0.2.0"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func usage(fs *flag.FlagSet, w io.Writer) {
	fmt.Fprintf(w, `ai-ebpf-agent %s - CVE-to-eBPF filter generator for LoongFire

Generates a small XDP or tc filter (DNS query name or TLS SNI matching) from a
CVE / threat description using the DeepSeek LLM API, compiles it with clang,
checks the ELF object, runs attack/benign replay tests in userspace, and drops
a ready-to-load .o file into the output directory. It never loads the program
into the kernel and never embeds or prints the API key.

Usage:
  ai-ebpf-agent --scenario dns --cve "CVE-2024-XXXXX: ..." [options]
  ai-ebpf-agent --scenario sni --cve-file advisory.txt [options]
  cat advisory.txt | ai-ebpf-agent --scenario dns --stdin

Input (exactly one):
  --cve string          CVE / threat description text
  --cve-file string     Read the CVE / threat description from a file
  --stdin               Read the CVE / threat description from stdin

Generation:
  --scenario string     dns (UDP/53 query name) or sni (TLS ClientHello SNI) (default "dns")
  --loader string       Target loader on LoongFire: xdp (xdp-loader from xdp-tools,
                        SEC("xdp")) or tc (iproute2 tc/clsact, SEC("tc")) (default "xdp")
  --output-dir string   Staging directory for generated sources, .o and manifest
                        (default "out/<loader>-<scenario>")
  --model string        DeepSeek model (default $DEEPSEEK_MODEL or "deepseek-chat")
  --api-base string     API base URL (default $DEEPSEEK_API_BASE or "https://api.deepseek.com")
  --api-key-file string Env file containing DEEPSEEK_API_KEY (default: env var, then
                        $XDG_CONFIG_HOME/ai-ebpf-agent/env, ~/.config/ai-ebpf-agent/env,
                        /etc/ai-ebpf-agent/env)
  --max-attempts int    Maximum LLM attempts including compiler/replay feedback (default 3)
  --hint string         Extra guidance appended to the prompt (e.g. a kernel verifier
                        error captured from a manual load attempt)
  --max-tokens int      Maximum completion tokens per request (default 2048)
  --temperature float   Sampling temperature (default 0.1)
  --timeout duration    Per-request HTTP timeout (default 180s)

Build / verification:
  --clang string        Clang binary used for BPF and replay-harness compilation (default "clang")
  --ccflag value        Extra clang flag for the BPF compile step (repeatable)
  --attack value        Extra attack sample (DROP expected): a name, or raw:<hex frame> (repeatable)
  --attack-file value   File with attack samples, one per line (repeatable)
  --benign value        Extra benign sample (PASS expected): a name, or raw:<hex frame> (repeatable)
  --benign-file value   File with benign samples, one per line (repeatable)
  --version             Print version and exit

The API key is read at runtime only. It is never compiled into the binary, never
written to the output directory, and never logged.
`, version)
	fs.PrintDefaults()
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ai-ebpf-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cve         = fs.String("cve", "", "CVE / threat description text")
		cveFile     = fs.String("cve-file", "", "read CVE / threat description from file")
		useStdin    = fs.Bool("stdin", false, "read CVE / threat description from stdin")
		scenario    = fs.String("scenario", "dns", "dns or sni")
		loader      = fs.String("loader", "xdp", "target loader: xdp or tc")
		outputDir   = fs.String("output-dir", "", "staging output directory")
		model       = fs.String("model", "", "DeepSeek model")
		apiBase     = fs.String("api-base", "", "DeepSeek API base URL")
		apiKeyFile  = fs.String("api-key-file", "", "env file containing DEEPSEEK_API_KEY")
		maxAttempts = fs.Int("max-attempts", 3, "maximum LLM attempts")
		maxTokens   = fs.Int("max-tokens", 2048, "maximum completion tokens per request")
		temperature = fs.Float64("temperature", 0.1, "sampling temperature")
		timeout     = fs.Duration("timeout", 180*time.Second, "per-request HTTP timeout")
		clangBin    = fs.String("clang", "clang", "clang binary")
		hint        = fs.String("hint", "", "extra guidance appended to the prompt")
		showVersion = fs.Bool("version", false, "print version")
	)
	var (
		ccFlags     stringList
		attacks     stringList
		attackFiles stringList
		benigns     stringList
		benignFiles stringList
	)
	fs.Var(&ccFlags, "ccflag", "extra clang flag for BPF compile (repeatable)")
	fs.Var(&attacks, "attack", "attack sample (repeatable)")
	fs.Var(&attackFiles, "attack-file", "attack sample file (repeatable)")
	fs.Var(&benigns, "benign", "benign sample (repeatable)")
	fs.Var(&benignFiles, "benign-file", "benign sample file (repeatable)")
	fs.Usage = func() { usage(fs, stderr) }

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ai-ebpf-agent: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "ai-ebpf-agent %s\n", version)
		return 0
	}

	cfg := &Config{
		CVE:          *cve,
		CVEFile:      *cveFile,
		UseStdin:     *useStdin,
		Scenario:     strings.ToLower(strings.TrimSpace(*scenario)),
		Loader:       strings.ToLower(strings.TrimSpace(*loader)),
		OutputDir:    *outputDir,
		Model:        strings.TrimSpace(*model),
		APIBase:      strings.TrimSpace(*apiBase),
		APIKeyFile:   *apiKeyFile,
		MaxAttempts:  *maxAttempts,
		MaxTokens:    *maxTokens,
		Temperature:  *temperature,
		Timeout:      *timeout,
		Clang:        *clangBin,
		Hint:         strings.TrimSpace(*hint),
		CCFlags:      ccFlags,
		AttackInline: attacks,
		AttackFiles:  attackFiles,
		BenignInline: benigns,
		BenignFiles:  benignFiles,
	}

	if err := cfg.Normalize(); err != nil {
		fmt.Fprintf(stderr, "ai-ebpf-agent: %v\n", err)
		return 2
	}
	if err := resolveSecrets(cfg, stderr); err != nil {
		fmt.Fprintf(stderr, "ai-ebpf-agent: %v\n", err)
		return 2
	}

	cveText, err := loadCVE(cfg, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "ai-ebpf-agent: %v\n", err)
		return 2
	}
	cfg.CVE = cveText

	logf := func(format string, args ...any) {
		fmt.Fprintf(stderr, "[ai-ebpf-agent] "+format+"\n", args...)
	}

	ctx := context.Background()
	agent, err := NewAgent(cfg, logf)
	if err != nil {
		fmt.Fprintf(stderr, "ai-ebpf-agent: %v\n", err)
		return 1
	}

	res, err := agent.Run(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "\nai-ebpf-agent: FAILED: %v\n", err)
		if res != nil && res.ManifestPath != "" {
			fmt.Fprintf(stderr, "ai-ebpf-agent: diagnostic manifest written to %s\n", res.ManifestPath)
		}
		return 1
	}

	printSuccess(stdout, res)
	return 0
}

func printSuccess(w io.Writer, res *Result) {
	m := res.Manifest
	fmt.Fprintf(w, "\nai-ebpf-agent: SUCCESS\n")
	fmt.Fprintf(w, "  scenario:   %s\n", m.Scenario)
	fmt.Fprintf(w, "  loader:     %s (section %q)\n", m.Loader, sectionOf(m))
	fmt.Fprintf(w, "  attempts:   %d\n", m.Attempts)
	fmt.Fprintf(w, "  model:      %s\n", m.Model)
	fmt.Fprintf(w, "  tokens:     %d prompt / %d completion\n",
		m.Tokens.PromptTokens, m.Tokens.CompletionTokens)
	if len(m.Patterns) > 0 {
		fmt.Fprintf(w, "  patterns:   %s\n", strings.Join(m.Patterns, ", "))
	} else {
		fmt.Fprintf(w, "  patterns:   (none - length/structural matching)\n")
	}
	fmt.Fprintf(w, "  BPF object: %s\n", res.ObjectPath)
	if m.Object != nil {
		fmt.Fprintf(w, "  ELF check:  %s %s, %d program bytes, license %q, BTF=%v, relocs=%d\n",
			m.Object.ELFClass, m.Object.Machine, m.Object.ProgramBytes, m.Object.License,
			m.Object.HasBTF, m.Object.ProgramRelocs)
	}
	fmt.Fprintf(w, "  sources:    %s\n", res.OutputDir)
	fmt.Fprintf(w, "  manifest:   %s\n", res.ManifestPath)

	if m.Plan != nil {
		fmt.Fprintf(w, "\nThe program was NOT loaded automatically. Review the generated code, then deploy\n")
		fmt.Fprintf(w, "the .o file to your LoongFire firewall and load it manually (%s loader):\n\n", m.Plan.Loader)
		fmt.Fprintf(w, "  scp %s root@<loongfire>:/root/filter.bpf.o\n", res.ObjectPath)
		for _, c := range m.Plan.SetupCommands {
			fmt.Fprintf(w, "  %s\n", c)
		}
		for _, c := range m.Plan.LoadCommands {
			fmt.Fprintf(w, "  %s\n", c)
		}
		if m.Plan.StatusCommand != "" {
			fmt.Fprintf(w, "  %s\n", m.Plan.StatusCommand)
		}
		for _, c := range m.Plan.UnloadCommands {
			fmt.Fprintf(w, "  # rollback: %s\n", c)
		}
	}
}

func sectionOf(m *Manifest) string {
	if m.Plan != nil {
		return m.Plan.Section
	}
	return ""
}
