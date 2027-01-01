package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxFuncBytes  = 8000
	maxPatternLen = 64
)

var (
	funcStartRe = regexp.MustCompile(`(?m)^[ \t]*(?:static[ \t]+)?(?:__always_inline[ \t]+)?(?:static[ \t]+)?int[ \t]+check_blocklist[ \t]*\(`)
	funcSigRe   = regexp.MustCompile(`(?s)^static\s+__always_inline\s+int\s+check_blocklist\s*\(\s*const\s+char\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*__u32\s+([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\{`)
	identCallRe = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	helperRe    = regexp.MustCompile(`\b(ai_match_(?:exact|prefix|suffix|domain))\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*("(?:[^"\\]|\\.)*")\s*,\s*([^)]+?)\s*\)`)
	wordRe      = regexp.MustCompile(`\b\w+\b`)
)

// GeneratedFunc is a validated, normalised generated function.
type GeneratedFunc struct {
	Raw      string   // function with original literals (length constants fixed)
	Hoisted  string   // function with string literals replaced by AI_PAT_N identifiers
	Patterns []string // literal values in declaration order
	Params   [2]string
}

// pickCodeBlock extracts the first fenced code block containing check_blocklist
// (fenced=true), or returns the whole text when no fence is present.
func pickCodeBlock(raw string) (string, bool) {
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var blocks []string
	var cur []string
	inFence := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "```") {
			if inFence {
				blocks = append(blocks, strings.Join(cur, "\n"))
				cur = nil
				inFence = false
			} else {
				inFence = true
				cur = nil
			}
			continue
		}
		if inFence {
			cur = append(cur, ln)
		}
	}
	for _, b := range blocks {
		if strings.Contains(b, "check_blocklist") {
			return b, true
		}
	}
	return text, false
}

// extractFunction locates and cuts out the check_blocklist function.
func extractFunction(raw string) (string, error) {
	code, fenced := pickCodeBlock(raw)
	loc := funcStartRe.FindStringIndex(code)
	if loc == nil {
		return "", fmt.Errorf(`no function definition found; expected "static __always_inline int check_blocklist(const char *name, __u32 len) { ... }"`)
	}
	start := loc[0]
	for start < len(code) && (code[start] == ' ' || code[start] == '\t') {
		start++
	}
	prefix := strings.TrimSpace(stripComments(code[:start]))
	if fenced && prefix != "" {
		return "", fmt.Errorf("unexpected content before check_blocklist in the code block: %q", truncate(prefix, 80))
	}
	if !fenced {
		for _, ln := range strings.Split(prefix, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "#") && !strings.HasPrefix(ln, "# ") {
				return "", fmt.Errorf("preprocessor directives are not allowed: %q", truncate(ln, 80))
			}
		}
	}
	openRel := strings.IndexByte(code[start:], '{')
	if openRel < 0 {
		return "", fmt.Errorf("check_blocklist has no opening brace")
	}
	braceStart := start + openRel
	braceEnd, err := matchBrace(code, braceStart)
	if err != nil {
		return "", err
	}
	fn := strings.TrimSpace(code[start : braceEnd+1])

	rest := code[braceEnd+1:]
	rest = stripComments(rest)
	rest = strings.TrimSpace(rest)
	if rest != "" {
		return "", fmt.Errorf("unexpected content after check_blocklist (only the function is allowed): %q", truncate(rest, 80))
	}
	if len(fn) > maxFuncBytes {
		return "", fmt.Errorf("function is too large (%d bytes, limit %d)", len(fn), maxFuncBytes)
	}
	return fn, nil
}

// matchBrace returns the index of the '}' matching the '{' at pos,
// skipping string/char literals and comments.
func matchBrace(s string, pos int) (int, error) {
	depth := 0
	i := pos
	for i < len(s) {
		c := s[i]
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				return 0, fmt.Errorf("unterminated line comment")
			}
			i += j + 1
			continue
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				return 0, fmt.Errorf("unterminated block comment")
			}
			i += 2 + j + 2
			continue
		case c == '"' || c == '\'':
			q := c
			i++
			for i < len(s) {
				if s[i] == '\\' {
					i += 2
					continue
				}
				if s[i] == q {
					i++
					break
				}
				i++
			}
			continue
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
		i++
	}
	return 0, fmt.Errorf("unbalanced braces in generated function")
}

func stripComments(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				return b.String()
			}
			b.WriteByte('\n')
			i += j + 1
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				return b.String()
			}
			i += 2 + j + 2
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// maskLiterals blanks out comments, string literals and char literals while
// preserving line structure, so keyword/call checks only inspect real code.
func maskLiterals(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			j := strings.IndexByte(s[i:], '\n')
			if j < 0 {
				j = len(s) - i
			}
			for k := 0; k < j; k++ {
				b.WriteByte(' ')
			}
			i += j
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				end = len(s) - i
			} else {
				end += 4
			}
			for k := 0; k < end; k++ {
				if s[i+k] == '\n' {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
			}
			i += end
		case c == '"' || c == '\'':
			q := c
			b.WriteByte(' ')
			i++
			for i < len(s) {
				if s[i] == '\\' {
					b.WriteByte(' ')
					if i+1 < len(s) {
						b.WriteByte(' ')
					}
					i += 2
					continue
				}
				ch := s[i]
				if ch == '\n' {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
				i++
				if ch == q {
					break
				}
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

var forbiddenWords = []string{
	"for", "while", "do", "goto", "switch", "break", "continue",
	"asm", "__asm", "__asm__", "volatile", "typeof", "typedef",
	"struct", "union", "enum", "extern", "static_assert", "_Static_assert",
}

var allowedCallees = map[string]bool{
	"check_blocklist": true,
	"ai_match_exact":  true,
	"ai_match_prefix": true,
	"ai_match_suffix": true,
	"ai_match_domain": true,
	"if":              true,
	"sizeof":          true,
}

// prepareGenerated validates the extracted function, fixes pattern length
// constants, and hoists string literals into named .rodata arrays.
func prepareGenerated(fn string) (*GeneratedFunc, error) {
	sig := funcSigRe.FindStringSubmatch(fn)
	if sig == nil {
		return nil, fmt.Errorf("function signature must be exactly: static __always_inline int check_blocklist(const char *name, __u32 len) { ... }")
	}
	params := [2]string{sig[1], sig[2]}

	masked := maskLiterals(fn)
	if strings.Contains(masked, "#") {
		return nil, fmt.Errorf("preprocessor directives (#include/#define/...) are not allowed")
	}
	if strings.Contains(masked, "bpf_") {
		return nil, fmt.Errorf("bpf_* helpers (including bpf_tail_call) are not allowed in the generated function")
	}
	if strings.ContainsAny(masked, "[]") {
		return nil, fmt.Errorf("array indexing is not allowed; compare names only through the ai_match_* helpers")
	}
	for _, kw := range forbiddenWords {
		if regexp.MustCompile(`\b` + kw + `\b`).MatchString(masked) {
			return nil, fmt.Errorf("keyword %q is not allowed; use only if/else, return, len comparisons and ai_match_* helpers", kw)
		}
	}
	if strings.Count(masked, "check_blocklist") != 1 {
		return nil, fmt.Errorf("the output must contain exactly one function definition (check_blocklist) and no recursion")
	}
	for _, m := range identCallRe.FindAllStringSubmatch(masked, -1) {
		name := m[1]
		if !allowedCallees[name] {
			return nil, fmt.Errorf("call to %q is not allowed; only ai_match_exact/prefix/suffix/domain may be called", name)
		}
	}

	// Fix constant pattern lengths and validate them.
	fixed, err := fixPatternLengths(fn)
	if err != nil {
		return nil, err
	}
	hoisted, patterns, err := hoistLiterals(fixed)
	if err != nil {
		return nil, err
	}
	// Re-check signature on the hoisted code (the signature has no literals).
	if !funcSigRe.MatchString(hoisted) {
		return nil, fmt.Errorf("internal error: hoisting changed the function signature")
	}
	// The function must end with the closing brace only.
	if strings.TrimSpace(fixed) == "" {
		return nil, fmt.Errorf("empty generated function")
	}
	return &GeneratedFunc{
		Raw:      fixed,
		Hoisted:  hoisted,
		Patterns: patterns,
		Params:   params,
	}, nil
}

// fixPatternLengths rewrites ai_match_*(name, len, "lit", N) so N equals the
// real byte length of "lit", and rejects non-constant length arguments.
func fixPatternLengths(fn string) (string, error) {
	var firstErr error
	out := helperRe.ReplaceAllStringFunc(fn, func(m string) string {
		if firstErr != nil {
			return m
		}
		idx := helperRe.FindStringSubmatchIndex(m)
		if idx == nil {
			return m
		}
		litTok := m[idx[8]:idx[9]]
		lenExpr := strings.TrimSpace(m[idx[10]:idx[11]])

		val, err := strconv.Unquote(litTok)
		if err != nil {
			firstErr = fmt.Errorf("invalid string literal %s: %v", litTok, err)
			return m
		}
		if len(val) == 0 {
			firstErr = fmt.Errorf("empty pattern literal is not allowed")
			return m
		}
		if len(val) > maxPatternLen {
			firstErr = fmt.Errorf("pattern %q is %d bytes; maximum is %d", val, len(val), maxPatternLen)
			return m
		}
		for k := 0; k < len(val); k++ {
			if val[k] < 0x20 || val[k] > 0x7e {
				firstErr = fmt.Errorf("pattern %q contains non-printable or non-ASCII bytes", val)
				return m
			}
		}
		want := strconv.Itoa(len(val))
		if lenExpr != want {
			// Only fix if the model wrote a plain decimal number.
			if _, err := strconv.Atoi(lenExpr); err != nil {
				firstErr = fmt.Errorf("pattern length argument %q for %s must be a decimal integer constant", lenExpr, litTok)
				return m
			}
			return m[:idx[10]] + want + m[idx[11]:]
		}
		return m
	})
	if firstErr != nil {
		return "", firstErr
	}
	return out, nil
}

// hoistLiterals replaces every double-quoted string literal in code with an
// identifier (AI_PAT_N) and returns the decoded patterns in declaration order.
// Comments and char literals are preserved untouched.
func hoistLiterals(fn string) (string, []string, error) {
	var b strings.Builder
	seen := map[string]string{}
	var patterns []string
	i := 0
	for i < len(fn) {
		c := fn[i]
		switch {
		case c == '/' && i+1 < len(fn) && fn[i+1] == '/':
			j := strings.IndexByte(fn[i:], '\n')
			if j < 0 {
				b.WriteString(fn[i:])
				i = len(fn)
			} else {
				b.WriteString(fn[i : i+j+1])
				i += j + 1
			}
		case c == '/' && i+1 < len(fn) && fn[i+1] == '*':
			j := strings.Index(fn[i+2:], "*/")
			if j < 0 {
				return "", nil, fmt.Errorf("unterminated block comment")
			}
			b.WriteString(fn[i : i+2+j+2])
			i += 2 + j + 2
		case c == '\'':
			j := i + 1
			closed := false
			for j < len(fn) {
				if fn[j] == '\\' {
					j += 2
					continue
				}
				if fn[j] == '\'' {
					j++
					closed = true
					break
				}
				j++
			}
			if !closed {
				return "", nil, fmt.Errorf("unterminated character literal")
			}
			b.WriteString(fn[i:j])
			i = j
		case c == '"':
			j := i + 1
			closed := false
			for j < len(fn) {
				if fn[j] == '\\' {
					j += 2
					continue
				}
				if fn[j] == '"' {
					j++
					closed = true
					break
				}
				j++
			}
			if !closed {
				return "", nil, fmt.Errorf("unterminated string literal")
			}
			tok := fn[i:j]
			val, err := strconv.Unquote(tok)
			if err != nil {
				return "", nil, fmt.Errorf("invalid string literal %s", tok)
			}
			id, ok := seen[val]
			if !ok {
				id = fmt.Sprintf("AI_PAT_%d", len(patterns))
				seen[val] = id
				patterns = append(patterns, val)
			}
			b.WriteString(id)
			i = j
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), patterns, nil
}

// patternDeclarations renders the hoisted .rodata arrays.
func patternDeclarations(patterns []string) string {
	if len(patterns) == 0 {
		return "/* no literal patterns */\n"
	}
	var b strings.Builder
	for i, p := range patterns {
		fmt.Fprintf(&b, "static const char AI_PAT_%d[] AI_RODATA = %s;\n", i, strconv.Quote(p))
	}
	return b.String()
}
