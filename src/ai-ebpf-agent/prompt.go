package main

import (
	"fmt"
	"strings"
)

// scenarioSpec describes one supported XDP scenario.
type scenarioSpec struct {
	Name       string // dns | sni
	Display    string // human readable
	What       string // name meaning in prompt
	ParserFunc string // ai_parse_dns / ai_parse_sni
	VectorKind string // label used in logs
}

func lookupScenario(name string) (*scenarioSpec, error) {
	switch name {
	case "dns":
		return &scenarioSpec{
			Name:       "dns",
			Display:    "DNS query name (UDP port 53)",
			What:       "a DNS query name extracted from the Question section (lower-cased, labels joined with '.', no trailing dot)",
			ParserFunc: "ai_parse_dns",
			VectorKind: "qname",
		}, nil
	case "sni":
		return &scenarioSpec{
			Name:       "sni",
			Display:    "TLS ClientHello SNI hostname (TCP port 443)",
			What:       "the server_name (SNI) hostname from a TLS ClientHello (lower-cased, no trailing dot)",
			ParserFunc: "ai_parse_sni",
			VectorKind: "sni",
		}, nil
	}
	return nil, fmt.Errorf("unsupported scenario %q", name)
}

// systemPrompt is static per scenario so it can be served from DeepSeek's
// automatic prefix cache on retries.
func systemPrompt(s *scenarioSpec) string {
	return fmt.Sprintf(`You are an eBPF/XDP C programmer working on the LoongFire firewall.
Your job: write ONE small C function that decides whether a parsed %s must be dropped.

%s is %s.
The parser skeleton has already validated packet bounds and passed you:
  - name: pointer to a 128-byte stack buffer containing the name (not NUL-terminated)
  - len : number of valid bytes in name

Return 1 to DROP the packet, 0 to PASS it.

EXACT required output - a single function, nothing else (no prose, no markdown):
static __always_inline int check_blocklist(const char *name, __u32 len)
{
    ...
    return 0;
}

Helpers already defined by the verified skeleton (do not redefine or include anything):
  int ai_match_exact (const char *name, __u32 len, const char *pat,  __u32 plen); // name == pat
  int ai_match_prefix(const char *name, __u32 len, const char *pat,  __u32 plen); // name starts with pat
  int ai_match_suffix(const char *name, __u32 len, const char *pat,  __u32 plen); // raw suffix
  int ai_match_domain(const char *name, __u32 len, const char *dom,  __u32 dlen); // dom or any subdomain of dom
Patterns are string literals of 1..64 printable ASCII bytes, and the length argument MUST be
a decimal integer constant matching the literal's byte length. Example:
    if (ai_match_domain(name, len, "evil.example.com", 17)) return 1;

HARD RULES (any violation makes the build fail and wastes a retry):
- Output only the single function check_blocklist, with the exact signature above.
- No #include, no #define, no typedef, no struct/union/enum, no global variables.
- No loops (for/while/do), no goto, no switch, no break/continue, no recursion.
- No function calls except ai_match_exact, ai_match_prefix, ai_match_suffix, ai_match_domain.
- No bpf_* helper calls and NO bpf_tail_call (LoongArch JIT is unstable with tail calls).
- No inline assembly, no volatile, no pointer arithmetic, no array indexing.
- Only simple if/else conditions, return statements, integer/len comparisons, && / || / !.
- Keep the function small (at most ~30 conditions).
- Never return 1 unconditionally: legitimate traffic must PASS.
- Finish with "return 0;" so unmatched traffic passes.

METHOD:
1. Read the vulnerability / threat description and identify concrete indicators: hostnames,
   domain suffixes, prefixes, label/length anomalies, protocol quirks.
2. Express the indicators with the ai_match_* helpers (prefer ai_match_domain for domains),
   plus simple len checks if the report describes structural anomalies.
3. If the report gives no concrete names but describes a pattern, encode that pattern
   (for example a suspicious prefix or overly long name) with explicit conditions.
4. Double-check every ai_match_* call passes the exact literal length.
`, s.Display, s.What, s.Display)
}

func userPrompt(s *scenarioSpec, cve, hint string) string {
	extra := ""
	if strings.TrimSpace(hint) != "" {
		extra = fmt.Sprintf("\nAdditional constraints / previous failure information (e.g. from a manual xdp-loader load):\n<<<\n%s\n>>>\n", strings.TrimSpace(hint))
	}
	return fmt.Sprintf(`Scenario: %s
Target: %s

Vulnerability / threat description:
<<<
%s
>>>
%s
Write the check_blocklist function now. Output only C code for the function.`, s.Display, s.What, strings.TrimSpace(cve), extra)
}

func retryFeedback(stage, detail string) string {
	return fmt.Sprintf(`Your previous answer was rejected at the %s stage.

Error / failure output:
<<<
%s
>>>

Analyse the error, fix the function, and reply again with ONLY the complete corrected
check_blocklist function (exact signature, no markdown, no explanations).`, stage, strings.TrimSpace(detail))
}
