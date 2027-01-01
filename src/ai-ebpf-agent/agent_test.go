package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const goodDNSFunc = `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    if (ai_match_domain(name, len, "evil.example.com", 16))
        return 1;
    if (ai_match_suffix(name, len, ".badcdn.net", 11))
        return 1;
    if (len > 60)
        return 1;
    return 0;
}`

const goodSNIFunc = `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    if (ai_match_domain(name, len, "blocked.example.net", 19))
        return 1;
    return 0;
}`

func TestExtractFunction(t *testing.T) {
	raw := "Here is the function:\n\n```c\n" + goodDNSFunc + "\n```\n\nHope this helps."
	fn, err := extractFunction(raw)
	if err != nil {
		t.Fatalf("extractFunction: %v", err)
	}
	if !strings.HasPrefix(fn, "static __always_inline int check_blocklist") {
		t.Fatalf("unexpected function start: %q", fn[:40])
	}
	if strings.Count(fn, "check_blocklist") != 1 {
		t.Fatalf("function content looks wrong: %s", fn)
	}

	if _, err := extractFunction("no function here"); err == nil {
		t.Fatal("expected error for missing function")
	}

	trailing := goodDNSFunc + "\nint something_else(void) { return 1; }"
	if _, err := extractFunction(trailing); err == nil {
		t.Fatal("expected error for trailing code")
	}
}

func TestPrepareGeneratedValidation(t *testing.T) {
	fn, err := extractFunction(goodDNSFunc)
	if err != nil {
		t.Fatal(err)
	}
	gen, err := prepareGenerated(fn)
	if err != nil {
		t.Fatalf("prepareGenerated: %v", err)
	}
	if len(gen.Patterns) != 2 || gen.Patterns[0] != "evil.example.com" || gen.Patterns[1] != ".badcdn.net" {
		t.Fatalf("patterns = %#v", gen.Patterns)
	}
	if !strings.Contains(gen.Hoisted, "AI_PAT_0") || strings.Contains(gen.Hoisted, `"evil.example.com"`) {
		t.Fatalf("literals were not hoisted:\n%s", gen.Hoisted)
	}

	badCases := map[string]string{
		"loop": `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    for (int i = 0; i < len; i++) { if (name[i] == 'x') return 1; }
    return 0;
}`,
		"tailcall": `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    bpf_tail_call(ctx, map, 0);
    return 0;
}`,
		"include": `#include <linux/bpf.h>
static __always_inline int check_blocklist(const char *name, __u32 len) { return 0; }`,
		"other-call": `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    if (evil_compare(name, len)) return 1;
    return 0;
}`,
		"indexing": `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    if (len > 3 && name[0] == 'x') return 1;
    return 0;
}`,
		"wrong-signature": `static int check_blocklist(const char *name, __u32 len) { return 0; }`,
	}
	for name, code := range badCases {
		fn, err := extractFunction(code)
		if err != nil {
			// Some cases (e.g. preprocessor before function) fail at extraction.
			continue
		}
		if _, err := prepareGenerated(fn); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestFixPatternLengths(t *testing.T) {
	fn := `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    if (ai_match_domain(name, len, "evil.com", 5)) return 1;
    return 0;
}`
	gen, err := prepareGenerated(fn)
	if err != nil {
		t.Fatalf("prepareGenerated: %v", err)
	}
	if !strings.Contains(gen.Raw, `"evil.com", 8`) {
		t.Fatalf("length not fixed:\n%s", gen.Raw)
	}

	bad := `static __always_inline int check_blocklist(const char *name, __u32 len)
{
    if (ai_match_domain(name, len, "evil.com", n)) return 1;
    return 0;
}`
	if _, err := prepareGenerated(bad); err == nil {
		t.Fatal("expected error for non-constant length")
	}
}

func TestScenarioLookup(t *testing.T) {
	for _, s := range []string{"dns", "sni"} {
		if _, err := lookupScenario(s); err != nil {
			t.Errorf("lookupScenario(%q): %v", s, err)
		}
	}
	if _, err := lookupScenario("http"); err == nil {
		t.Error("expected error for unsupported scenario")
	}
}

func TestDeriveAttackVectors(t *testing.T) {
	got := deriveAttackVectors("dns", []string{"evil.example.com", ".badcdn.net", "bad name", "Bad_Name.COM"})
	want := []string{"evil.example.com", "x.badcdn.net", "Bad_Name.COM"}
	if len(got) != len(want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %#v want %#v", got, want)
		}
	}
}

type mockChat struct {
	content      string
	finishReason string
	status       int
	errBody      string
	usage        Usage
}

func mockDeepSeek(t *testing.T, replies []mockChat, calls *int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(atomic.AddInt32(calls, 1)) - 1
		if r.URL.Path != "/chat/completions" {
			http.Error(w, "bad path "+r.URL.Path, 404)
			return
		}
		if r.Header.Get("Authorization") != "Bearer sk-test-key" {
			http.Error(w, "bad auth", 401)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if req["model"] == nil {
			http.Error(w, "missing model", 400)
			return
		}
		if n >= len(replies) {
			n = len(replies) - 1
		}
		rep := replies[n]
		if rep.status != 0 && rep.status != 200 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rep.status)
			fmt.Fprint(w, rep.errBody)
			return
		}
		finish := rep.finishReason
		if finish == "" {
			finish = "stop"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "deepseek-chat",
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": finish,
				"message": map[string]any{
					"role":    "assistant",
					"content": rep.content,
				},
			}},
			"usage": rep.usage,
		})
	}))
}

func TestDeepSeekClientRetryOn5xx(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{
		{status: 500, errBody: `{"error":{"message":"temporary"}}`},
		{content: "ok", usage: Usage{PromptTokens: 10, CompletionTokens: 3, TotalTokens: 13}},
	}, &calls)
	defer srv.Close()

	client := &DeepSeekClient{
		BaseURL:     srv.URL,
		APIKey:      "sk-test-key",
		Model:       "deepseek-chat",
		Temperature: 0.1,
		MaxTokens:   512,
		HTTPClient:  srv.Client(),
		RetryBase:   10 * time.Millisecond,
		MaxRetries:  3,
	}
	res, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if res.Content != "ok" || res.Usage.TotalTokens != 13 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", calls)
	}
}

func TestDeepSeekClientAuthError(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{{status: 401, errBody: `{"error":{"message":"invalid key"}}`}}, &calls)
	defer srv.Close()
	client := &DeepSeekClient{
		BaseURL: srv.URL, APIKey: "sk-test-key", Model: "deepseek-chat",
		HTTPClient: srv.Client(), RetryBase: time.Millisecond, MaxRetries: 2,
	}
	_, err := client.Chat(context.Background(), []Message{{Role: "user", Content: "hi"}})
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("expected auth error, got %v", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("auth errors must not be retried, calls=%d", calls)
	}
}

// writeFakeClangScript creates a wrapper that fakes the BPF compile (the build
// host for the Go tests may not have a BPF-capable clang) and delegates host
// compiles to the real clang. The fake BPF output is the raw bytes of payload.
func writeFakeClangScript(t *testing.T, realClang, payload string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fake-clang")
	script := fmt.Sprintf(`#!/bin/sh
out=""
target_bpf=0
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  case "$a" in bpf*) target_bpf=1 ;; esac
  prev="$a"
done
if [ "$target_bpf" = "1" ]; then
  if [ ! -f filter.bpf.c ]; then echo "filter.bpf.c missing" >&2; exit 1; fi
  if [ -z "$out" ]; then echo "no -o" >&2; exit 1; fi
  printf '%s' > "$out"
  exit 0
fi
exec %q "$@"
`, payload, realClang)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeFakeClang emits a minimal but structurally valid ELF64 EM_BPF object so
// the ELF preflight check succeeds without a BPF-capable clang.
func writeFakeClang(t *testing.T, realClang string) string {
	t.Helper()
	obj := minimalBPFObject([]string{"xdp", "tc"}, "GPL")
	return writeFakeClangScript(t, realClang, octalEscape(obj))
}

// octalEscape renders bytes as printf octal escapes (POSIX, no base64 needed).
func octalEscape(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		fmt.Fprintf(&sb, "\\%03o", c)
	}
	return sb.String()
}

// minimalBPFObject builds an ELF64 relocatable EM_BPF object containing one
// executable program section per name plus a "license" section (unless the
// license string is empty).
func minimalBPFObject(progSections []string, license string) []byte {
	const (
		shtProgbits = 1
		shtStrtab   = 3
		shfAlloc    = 0x2
		shfExec     = 0x4
	)
	var shstr bytes.Buffer
	shstr.WriteByte(0)
	addName := func(s string) uint32 {
		off := uint32(shstr.Len())
		shstr.WriteString(s)
		shstr.WriteByte(0)
		return off
	}
	type secDef struct {
		nameOff uint32
		typ     uint32
		flags   uint64
		info    uint32
		data    []byte
	}
	// A single "exit" instruction so the program section is non-empty.
	progBytes := []byte{0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0}

	secs := []secDef{{}} // SHT_NULL
	for _, name := range progSections {
		secs = append(secs, secDef{nameOff: addName(name), typ: shtProgbits, flags: shfAlloc | shfExec, data: progBytes})
	}
	if license != "" {
		secs = append(secs, secDef{nameOff: addName("license"), typ: shtProgbits, flags: shfAlloc,
			data: append([]byte(license), 0)})
	}
	shstrName := addName(".shstrtab")
	secs = append(secs, secDef{nameOff: shstrName, typ: shtStrtab, data: shstr.Bytes()})

	var buf bytes.Buffer
	buf.Write(make([]byte, 64)) // ELF header placeholder
	offsets := make([]uint64, len(secs))
	sizes := make([]uint64, len(secs))
	for i := 1; i < len(secs); i++ {
		if len(secs[i].data) == 0 {
			continue
		}
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		offsets[i] = uint64(buf.Len())
		sizes[i] = uint64(len(secs[i].data))
		buf.Write(secs[i].data)
	}
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
	shoff := uint64(buf.Len())
	put32 := func(v uint32) {
		var t [4]byte
		binary.LittleEndian.PutUint32(t[:], v)
		buf.Write(t[:])
	}
	put64 := func(v uint64) {
		var t [8]byte
		binary.LittleEndian.PutUint64(t[:], v)
		buf.Write(t[:])
	}
	for i := range secs {
		put32(secs[i].nameOff)
		put32(secs[i].typ)
		put64(secs[i].flags)
		put64(0) // sh_addr
		put64(offsets[i])
		put64(sizes[i])
		put32(0) // sh_link
		put32(secs[i].info)
		put64(8) // sh_addralign
		put64(0) // sh_entsize
	}

	out := buf.Bytes()
	copy(out[0:], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	le := binary.LittleEndian
	le.PutUint16(out[16:], 1)   // ET_REL
	le.PutUint16(out[18:], 247) // EM_BPF
	le.PutUint32(out[20:], 1)   // EV_CURRENT
	le.PutUint64(out[40:], shoff)
	le.PutUint16(out[52:], 64) // e_ehsize
	le.PutUint16(out[58:], 64) // e_shentsize
	le.PutUint16(out[60:], uint16(len(secs)))
	le.PutUint16(out[62:], uint16(len(secs)-1)) // e_shstrndx
	return out
}

func testConfig(t *testing.T, apiURL, clang, scenario, outDir string) *Config {
	t.Helper()
	return &Config{
		CVE:          "CVE-2026-0001: test vulnerability. Malicious DNS queries to evil.example.com or *.badcdn.net.",
		Scenario:     scenario,
		OutputDir:    outDir,
		Model:        "deepseek-chat",
		APIBase:      apiURL,
		APIKey:       "sk-test-key",
		APIKeySource: "test",
		MaxAttempts:  2,
		MaxTokens:    1024,
		Temperature:  0.1,
		Timeout:      10 * time.Second,
		Clang:        clang,
	}
}

func TestPipelineEndToEndDNS(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{{
		content: "```c\n" + goodDNSFunc + "\n```",
		usage:   Usage{PromptTokens: 100, CompletionTokens: 40, TotalTokens: 140},
	}}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	cfg := testConfig(t, srv.URL, writeFakeClang(t, "/usr/bin/clang"), "dns", outDir)
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	agent, err := NewAgent(cfg, nil)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	res, err := agent.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Manifest.Status != "ok" || res.Manifest.Attempts != 1 {
		t.Fatalf("unexpected manifest status: %+v", res.Manifest)
	}
	if res.Manifest.Tokens.PromptTokens != 100 || res.Manifest.Tokens.CompletionTokens != 40 {
		t.Fatalf("tokens: %+v", res.Manifest.Tokens)
	}
	for _, f := range []string{"filter.bpf.o", "filter.bpf.c", "generated.c", "ai_core.h", "replay.log", "manifest.json", "vectors_attack.txt", "vectors_benign.txt"} {
		if _, err := os.Stat(filepath.Join(outDir, f)); err != nil {
			t.Errorf("missing artifact %s: %v", f, err)
		}
	}
	replayLog, _ := os.ReadFile(filepath.Join(outDir, "replay.log"))
	if !strings.Contains(string(replayLog), "replay summary: attack 2/2 dropped, benign 6/6 passed") {
		t.Fatalf("unexpected replay log:\n%s", replayLog)
	}
	// The API key must never be written to any output artifact.
	entries, _ := os.ReadDir(outDir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(outDir, e.Name()))
		if strings.Contains(string(b), "sk-test-key") {
			t.Fatalf("API key leaked into %s", e.Name())
		}
	}
}

func TestPipelineEndToEndSNI(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{{
		content: goodSNIFunc,
		usage:   Usage{PromptTokens: 90, CompletionTokens: 30, TotalTokens: 120},
	}}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	cfg := testConfig(t, srv.URL, writeFakeClang(t, "/usr/bin/clang"), "sni", outDir)
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	agent, err := NewAgent(cfg, nil)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	res, err := agent.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Manifest.Status != "ok" {
		t.Fatalf("manifest: %+v", res.Manifest)
	}
	replayLog, _ := os.ReadFile(filepath.Join(outDir, "replay.log"))
	if !strings.Contains(string(replayLog), "replay summary: attack 1/1 dropped, benign 5/5 passed") {
		t.Fatalf("unexpected replay log:\n%s", replayLog)
	}
}

func TestPipelineRetriesAfterValidationError(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{
		{content: "```c\nstatic __always_inline int check_blocklist(const char *name, __u32 len)\n{\n    for (int i = 0; i < len; i++) return 1;\n    return 0;\n}\n```"},
		{content: "```c\n" + goodDNSFunc + "\n```"},
	}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	cfg := testConfig(t, srv.URL, writeFakeClang(t, "/usr/bin/clang"), "dns", outDir)
	cfg.MaxAttempts = 3
	cfg.Normalize()
	agent, _ := NewAgent(cfg, nil)
	res, err := agent.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Manifest.Attempts != 2 {
		t.Fatalf("expected 2 attempts, got %d", res.Manifest.Attempts)
	}
	if len(res.Manifest.Errors) != 1 || res.Manifest.Errors[0].Stage != "validation" {
		t.Fatalf("expected one validation error, got %+v", res.Manifest.Errors)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("expected 2 API calls, got %d", calls)
	}
}

func TestPipelineRetriesAfterReplayFailure(t *testing.T) {
	var calls int32
	dropAll := "```c\nstatic __always_inline int check_blocklist(const char *name, __u32 len)\n{\n    return 1;\n}\n```"
	srv := mockDeepSeek(t, []mockChat{
		{content: dropAll},
		{content: goodDNSFunc},
	}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	cfg := testConfig(t, srv.URL, writeFakeClang(t, "/usr/bin/clang"), "dns", outDir)
	cfg.AttackInline = []string{"evil.example.com"}
	cfg.MaxAttempts = 3
	cfg.Normalize()
	agent, _ := NewAgent(cfg, nil)
	res, err := agent.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Manifest.Attempts != 2 {
		t.Fatalf("expected 2 attempts, got %d", res.Manifest.Attempts)
	}
	if len(res.Manifest.Errors) != 1 || res.Manifest.Errors[0].Stage == "" ||
		!strings.Contains(res.Manifest.Errors[0].Stage, "replay") {
		t.Fatalf("expected replay error, got %+v", res.Manifest.Errors)
	}
}

func TestPipelineFailsAfterMaxAttempts(t *testing.T) {
	var calls int32
	bad := "```c\nstatic __always_inline int check_blocklist(const char *name, __u32 len)\n{\n    return 1;\n}\n```"
	srv := mockDeepSeek(t, []mockChat{{content: bad}}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	cfg := testConfig(t, srv.URL, writeFakeClang(t, "/usr/bin/clang"), "dns", outDir)
	cfg.MaxAttempts = 2
	cfg.Normalize()
	agent, _ := NewAgent(cfg, nil)
	res, err := agent.Run(context.Background())
	if err == nil {
		t.Fatal("expected failure")
	}
	if res == nil || res.Manifest.Status != "failed" || res.Manifest.Attempts != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if _, statErr := os.Stat(filepath.Join(outDir, "manifest.json")); statErr != nil {
		t.Fatalf("manifest not written on failure: %v", statErr)
	}
}

func TestLoaderSpecAndPlan(t *testing.T) {
	for _, l := range []string{"xdp", "tc"} {
		if _, ok := loaderSpec(l); !ok {
			t.Errorf("loaderSpec(%q) not supported", l)
		}
		plan, err := loaderPlan(l)
		if err != nil {
			t.Fatalf("loaderPlan(%q): %v", l, err)
		}
		if len(plan.LoadCommands) == 0 || len(plan.UnloadCommands) == 0 {
			t.Errorf("loaderPlan(%q): empty commands: %+v", l, plan)
		}
	}
	if _, ok := loaderSpec("bogus"); ok {
		t.Error("loaderSpec(bogus) should not be supported")
	}
	xdp, _ := loaderPlan("xdp")
	if xdp.Section != "xdp" || !strings.Contains(xdp.LoadCommands[0], "xdp-loader load") {
		t.Errorf("unexpected xdp plan: %+v", xdp)
	}
	tc, _ := loaderPlan("tc")
	if tc.Section != "tc" || !strings.Contains(tc.LoadCommands[0], "bpf da obj filter.bpf.o sec tc") {
		t.Errorf("unexpected tc plan: %+v", tc)
	}
}

func TestNormalizeRejectsUnknownLoader(t *testing.T) {
	cfg := &Config{
		CVE: "CVE-2026-0001", Scenario: "dns", Loader: "netfilter",
		MaxAttempts: 1, MaxTokens: 512, Timeout: time.Second,
	}
	if err := cfg.Normalize(); err == nil {
		t.Fatal("expected error for unsupported loader")
	}
}

func TestInspectBPFObject(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.o")
	if err := os.WriteFile(good, minimalBPFObject([]string{"xdp", "tc"}, "GPL"), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := inspectBPFObject(good, "xdp")
	if err != nil {
		t.Fatalf("inspect xdp: %v", err)
	}
	if info.ProgramSection != "xdp" || info.License != "GPL" || info.ProgramBytes == 0 || info.ProgramRelocs != 0 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if _, err := inspectBPFObject(good, "tc"); err != nil {
		t.Fatalf("inspect tc: %v", err)
	}
	if _, err := inspectBPFObject(good, "missing"); err == nil {
		t.Fatal("expected error for missing program section")
	}

	noLic := filepath.Join(dir, "nolic.o")
	_ = os.WriteFile(noLic, minimalBPFObject([]string{"xdp"}, ""), 0o644)
	if _, err := inspectBPFObject(noLic, "xdp"); err == nil || !strings.Contains(err.Error(), "license") {
		t.Fatalf("expected license error, got %v", err)
	}

	garbage := filepath.Join(dir, "garbage.o")
	_ = os.WriteFile(garbage, []byte("not an elf object"), 0o644)
	if _, err := inspectBPFObject(garbage, "xdp"); err == nil {
		t.Fatal("expected error for non-ELF file")
	}
}

func TestPipelineEndToEndTC(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{{
		content: "```c\n" + goodDNSFunc + "\n```",
		usage:   Usage{PromptTokens: 80, CompletionTokens: 30, TotalTokens: 110},
	}}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	cfg := testConfig(t, srv.URL, writeFakeClang(t, "/usr/bin/clang"), "dns", outDir)
	cfg.Loader = "tc"
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	agent, err := NewAgent(cfg, nil)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	res, err := agent.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	m := res.Manifest
	if m.Loader != "tc" || m.Plan == nil || m.Plan.Section != "tc" || m.Object == nil || m.Object.ProgramSection != "tc" {
		t.Fatalf("unexpected tc manifest: %+v", m)
	}
	src, _ := os.ReadFile(filepath.Join(outDir, "filter.bpf.c"))
	for _, want := range []string{`SEC("tc")`, "TC_ACT_SHOT", "TC_ACT_OK", "struct __sk_buff"} {
		if !strings.Contains(string(src), want) {
			t.Errorf("tc source missing %q", want)
		}
	}
	if strings.Contains(string(src), "xdp_md") || strings.Contains(string(src), "XDP_DROP") {
		t.Error("tc source must not reference XDP types/returns")
	}
	manifestJSON, _ := os.ReadFile(filepath.Join(outDir, "manifest.json"))
	for _, want := range []string{`"loader": "tc"`, "tc filter add dev <iface> ingress bpf da obj filter.bpf.o sec tc", `"program_section": "tc"`} {
		if !strings.Contains(string(manifestJSON), want) {
			t.Errorf("manifest missing %q", want)
		}
	}
	if strings.Contains(string(manifestJSON), "xdp-loader") {
		t.Error("tc manifest must not contain xdp-loader commands")
	}
}

func TestPipelineFailsOnInvalidELF(t *testing.T) {
	var calls int32
	srv := mockDeepSeek(t, []mockChat{{content: "```c\n" + goodDNSFunc + "\n```"}}, &calls)
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "out")
	clang := writeFakeClangScript(t, "/usr/bin/clang", "not-an-elf")
	cfg := testConfig(t, srv.URL, clang, "dns", outDir)
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	agent, err := NewAgent(cfg, nil)
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	res, err := agent.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "preflight") {
		t.Fatalf("expected preflight failure, got %v", err)
	}
	if res == nil || res.Manifest.Status != "failed" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("preflight failure must not retry the LLM, calls=%d", calls)
	}
}
